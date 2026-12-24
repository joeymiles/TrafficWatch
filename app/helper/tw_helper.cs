// TrafficWatch live DNS + TCP helper (Windows, runs as administrator).
//
// Reads two Windows event sources straight from memory, through a trace session
// of its own, and passes parsed fields to TrafficWatch over a private pipe. When
// the user turns that on, it also reads new entries in Sysmon's own log. It
// changes no Windows logging or audit setting, writes nothing to disk, never
// sees the contents of traffic, and stops when TrafficWatch stops.
//
// helper_ipc.py starts it: Windows compiles this file in memory after checking
// that it is exactly the file this TrafficWatch version was made with. After an
// edit, update HELPER_SHA256 there (a test prints the new value).
// Keep to C# 5 and ASCII: the compiler that ships with Windows is that old.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace TrafficWatch
{
    public static class Helper
    {
        const string SessionName = "TrafficWatch-live";
        const int IdleExitSec = 90;
        const int MaxFlows = 4000;
        const int MaxQueue = 1000;
        // Safety stop, so that measuring traffic can never slow the PC down.
        const int MaxEventsPerSec = 20000;
        const double MaxCpuShare = 0.4; // of one core
        const int PauseSec = 600;

        static readonly Guid DnsProvider = new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
        static readonly Guid TcpProvider = new Guid("7dd42a49-5329-4832-8dfd-43d979153a88");
        const ushort DnsDone = 3008;
        // send, receive, connect, disconnect, accept: IPv4, then the same for IPv6
        static readonly ushort[] TcpIds = { 10, 11, 12, 13, 15, 26, 27, 28, 29, 31 };

        struct FlowKey : IEquatable<FlowKey>
        {
            public ulong L1, L2, R1, R2;
            public ushort LPort, RPort;
            public bool V6;
            public bool Equals(FlowKey o)
            {
                return L1 == o.L1 && L2 == o.L2 && R1 == o.R1 && R2 == o.R2
                    && LPort == o.LPort && RPort == o.RPort && V6 == o.V6;
            }
            public override bool Equals(object o) { return o is FlowKey && Equals((FlowKey)o); }
            public override int GetHashCode()
            {
                return ((L1 ^ R1) * 31 + (L2 ^ R2) * 17).GetHashCode() ^ ((LPort << 16) | RPort);
            }
        }

        sealed class Flow
        {
            public int Pid;
            public string Dir; // "connect" or "accept"; null when we did not see it open
            public long Out, In;
            public DateTime Opened, Seen;
            public bool Dirty;
        }

        static readonly object Gate = new object();
        static readonly Dictionary<FlowKey, Flow> Flows = new Dictionary<FlowKey, Flow>();
        static readonly Queue<string> Pending = new Queue<string>();
        static readonly Dictionary<int, KeyValuePair<DateTime, string>> Names =
            new Dictionary<int, KeyValuePair<DateTime, string>>();
        static ulong session;
        static bool dnsOn, tcpOn;
        static volatile bool stopping;
        static string tcpError = "", lastError = "";
        static long dnsCount, tcpCount, eventsSeen, dropped;
        static int trips, hotRate, hotCpu, eventRate;
        static long lastSeen;
        static DateTime lastTick = DateTime.UtcNow, pausedAt;
        static TimeSpan lastCpu;
        static readonly Native.EventCallback OnEventRef = OnEvent; // kept alive for Windows

        public static int Run(int parentPid, string clientSid, string pipeName)
        {
            using (Mutex one = new Mutex(false, "Global\\TrafficWatch-helper"))
            {
                // An earlier helper needs a moment to notice that its TrafficWatch closed.
                try { if (!one.WaitOne(8000)) return 7; }
                catch (AbandonedMutexException) { }
                Process parent;
                try { parent = Process.GetProcessById(parentPid); IntPtr hold = parent.Handle; }
                catch (Exception) { return 0; }
                try
                {
                    int err = StartSession();
                    if (err != 0) return err == 5 ? 5 : 6;
                    Serve(parent, parentPid, clientSid, pipeName);
                    return 0;
                }
                finally
                {
                    stopping = true;
                    StopSysmon();
                    StopSession();
                }
            }
        }

        // --- trace session -------------------------------------------------

        static IntPtr NewProperties()
        {
            int size = Marshal.SizeOf(typeof(Native.TraceProperties));
            int total = size + 2 * (SessionName.Length + 1);
            IntPtr p = Marshal.AllocHGlobal(total);
            for (int i = 0; i < total; i++) Marshal.WriteByte(p, i, 0);
            Native.TraceProperties t = new Native.TraceProperties();
            t.WnodeSize = (uint)total;
            t.ClientContext = 1;
            t.WnodeFlags = 0x00020000; // WNODE_FLAG_TRACED_GUID
            t.BufferSizeKb = 64;
            t.MinimumBuffers = 8;
            t.MaximumBuffers = 32;
            t.LogFileMode = 0x00000100; // EVENT_TRACE_REAL_TIME_MODE
            t.FlushTimer = 1;
            t.LoggerNameOffset = (uint)size;
            Marshal.StructureToPtr(t, p, false);
            return p;
        }

        static void StopSession()
        {
            IntPtr p = NewProperties();
            try { Native.ControlTraceW(0, SessionName, p, 1); }
            finally { Marshal.FreeHGlobal(p); }
        }

        static int StartSession()
        {
            StopSession(); // one left behind by a helper that was killed
            IntPtr p = NewProperties();
            int err;
            try { err = Native.StartTraceW(out session, SessionName, p); }
            finally { Marshal.FreeHGlobal(p); }
            if (err != 0) return err;

            err = Listen(DnsProvider, true, 0, new ushort[] { DnsDone });
            dnsOn = err == 0;
            if (err != 0) lastError = "DNS events: Windows error " + err;
            StartTcp();

            Native.LogFile log = new Native.LogFile();
            log.LoggerName = SessionName;
            log.ProcessTraceMode = 0x00000100 | 0x10000000; // real time, event records
            log.EventRecordCallback = OnEventRef;
            ulong reader = Native.OpenTraceW(ref log);
            if (reader == ulong.MaxValue || (IntPtr.Size == 4 && reader == uint.MaxValue))
                return Marshal.GetLastWin32Error();
            Thread t = new Thread(delegate()
            {
                Native.ProcessTrace(new ulong[] { reader }, 1, IntPtr.Zero, IntPtr.Zero);
                Native.CloseTrace(reader);
                stopping = true; // the session ended, so there is nothing left to do
            });
            t.IsBackground = true;
            t.Start();
            return 0;
        }

        static int Listen(Guid provider, bool on, ulong keywords, ushort[] ids)
        {
            // Windows drops every other event before it costs anything.
            IntPtr filter = Marshal.AllocHGlobal(4 + 2 * ids.Length);
            IntPtr desc = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.WriteByte(filter, 0, 1);
                Marshal.WriteByte(filter, 1, 0);
                Marshal.WriteInt16(filter, 2, (short)ids.Length);
                for (int i = 0; i < ids.Length; i++) Marshal.WriteInt16(filter, 4 + 2 * i, (short)ids[i]);
                Marshal.WriteInt64(desc, 0, filter.ToInt64());
                Marshal.WriteInt32(desc, 8, 4 + 2 * ids.Length);
                Marshal.WriteInt32(desc, 12, unchecked((int)0x80000200)); // EVENT_FILTER_TYPE_EVENT_ID
                Native.EnableParameters ep = new Native.EnableParameters();
                ep.Version = 2;
                ep.FilterDesc = desc;
                ep.FilterDescCount = 1;
                return Native.EnableTraceEx2(session, ref provider, on ? 1u : 0u, 4, keywords, 0, 0, ref ep);
            }
            finally
            {
                Marshal.FreeHGlobal(desc);
                Marshal.FreeHGlobal(filter);
            }
        }

        static bool StartTcp()
        {
            if (tcpOn) return true;
            if (trips >= 3) return false;
            if (trips > 0 && (DateTime.UtcNow - pausedAt).TotalSeconds < PauseSec * trips) return false;
            int err = Listen(TcpProvider, true, 0x30, TcpIds);
            tcpOn = err == 0;
            tcpError = err == 0 ? "" : "TCP events: Windows error " + err;
            return tcpOn;
        }

        static void StopTcp()
        {
            if (!tcpOn) return;
            Listen(TcpProvider, false, 0x30, TcpIds);
            tcpOn = false;
            lock (Gate) Flows.Clear();
        }

        // --- events (Windows calls this on the trace thread) ----------------

        static void OnEvent(IntPtr rec)
        {
            eventsSeen++;
            try
            {
                // EVENT_RECORD: process 12, time 16, provider 24, id 40, length 86, data 88 + pointer
                int id = (ushort)Marshal.ReadInt16(rec, 40);
                int len = (ushort)Marshal.ReadInt16(rec, 86);
                IntPtr data = Marshal.ReadIntPtr(rec, 88 + IntPtr.Size);
                int provider = Marshal.ReadInt32(rec, 24);
                if (provider == unchecked((int)0x7dd42a49)) OnTcp(id, data, len);
                else if (provider == 0x1c95126e && id == DnsDone)
                    OnDns(Marshal.ReadInt32(rec, 12), Marshal.ReadInt64(rec, 16), data, len);
            }
            catch (Exception) { } // one odd event must not end the session
        }

        static ushort Port(IntPtr p, int at)
        {
            return (ushort)((Marshal.ReadByte(p, at) << 8) | Marshal.ReadByte(p, at + 1));
        }

        static void OnTcp(int id, IntPtr d, int len)
        {
            bool v6 = id >= 26;
            int action = v6 ? id - 16 : id;
            if (action != 10 && action != 11 && action != 12 && action != 13 && action != 15) return;
            if (len < (v6 ? 44 : 20)) return;
            // PID, size, remote address, local address, remote port, local port
            int pid = Marshal.ReadInt32(d, 0);
            long size = (uint)Marshal.ReadInt32(d, 4);
            FlowKey k = new FlowKey();
            k.V6 = v6;
            int at;
            if (v6)
            {
                k.R1 = (ulong)Marshal.ReadInt64(d, 8); k.R2 = (ulong)Marshal.ReadInt64(d, 16);
                k.L1 = (ulong)Marshal.ReadInt64(d, 24); k.L2 = (ulong)Marshal.ReadInt64(d, 32);
                at = 40;
            }
            else
            {
                k.R1 = (uint)Marshal.ReadInt32(d, 8);
                k.L1 = (uint)Marshal.ReadInt32(d, 12);
                at = 16;
            }
            k.RPort = Port(d, at);
            k.LPort = Port(d, at + 2);
            DateTime now = DateTime.UtcNow;
            lock (Gate)
            {
                Flow f;
                bool open = action == 12 || action == 15;
                if (open || !Flows.TryGetValue(k, out f))
                {
                    if (action == 13) return;
                    f = new Flow();
                    f.Opened = now;
                    Flows[k] = f;
                }
                f.Seen = now;
                if (pid > 0) f.Pid = pid;
                if (action == 10) { f.Out += size; f.Dirty = true; }
                else if (action == 11) { f.In += size; f.Dirty = true; }
                else if (action == 13) { Push(TcpLine("close", k, f, now)); Flows.Remove(k); }
                else
                {
                    f.Dir = action == 12 ? "connect" : "accept";
                    Push(TcpLine("open", k, f, now));
                }
            }
        }

        static void OnDns(int pid, long time, IntPtr d, int len)
        {
            // name\0, type (4), options (8), status (4), results\0
            byte[] raw = new byte[len];
            Marshal.Copy(d, raw, 0, len);
            int end = 0;
            while (end + 1 < len && (raw[end] | raw[end + 1]) != 0) end += 2;
            string name = Encoding.Unicode.GetString(raw, 0, end).Trim().TrimEnd('.');
            int at = end + 2 + 4 + 8;
            if (name.Length == 0 || at + 4 > len) return;
            uint status = BitConverter.ToUInt32(raw, at);
            string results = Encoding.Unicode.GetString(raw, at + 4, len - at - 4).TrimEnd('\0');
            StringBuilder ips = new StringBuilder();
            int n = 0;
            foreach (string part in results.Split(';'))
            {
                IPAddress ip;
                string s = part.Trim();
                if (s.IndexOf('.') < 0 && s.IndexOf(':') < 0) continue;
                if (!IPAddress.TryParse(s, out ip)) continue;
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                if (n++ > 0) ips.Append(',');
                ips.Append(Quote(ip.ToString()));
                if (n >= 32) break;
            }
            string line = "{\"t\":\"dns\",\"pid\":" + (pid > 0 ? Num(pid) : "null")
                + ",\"proc\":" + Quote(ProcName(pid)) + ",\"name\":" + Quote(name)
                + ",\"status\":\"" + Num(status) + "\",\"nxdomain\":" + (status == 9003 ? "true" : "false")
                + ",\"results\":[" + ips + "],\"ts\":" + Quote(Iso(DateTime.FromFileTimeUtc(time))) + "}";
            lock (Gate) { dnsCount++; Push(line); }
        }

        static void Push(string line) // callers hold Gate
        {
            while (Pending.Count >= MaxQueue) { Pending.Dequeue(); dropped++; }
            Pending.Enqueue(line);
        }

        static string TcpLine(string kind, FlowKey k, Flow f, DateTime now)
        {
            tcpCount++;
            return "{\"t\":\"tcp\",\"kind\":\"" + kind + "\",\"dir\":" + Quote(f.Dir)
                + ",\"pid\":" + (f.Pid > 0 ? Num(f.Pid) : "null") + ",\"proc\":" + Quote(ProcName(f.Pid))
                + ",\"local_ip\":" + Quote(Address(k.V6, k.L1, k.L2)) + ",\"local_port\":" + Num(k.LPort)
                + ",\"remote_ip\":" + Quote(Address(k.V6, k.R1, k.R2)) + ",\"remote_port\":" + Num(k.RPort)
                + ",\"bytes_out\":" + Num(f.Out) + ",\"bytes_in\":" + Num(f.In)
                + ",\"duration_ms\":" + (f.Dir == null ? "null" : Num((long)(now - f.Opened).TotalMilliseconds))
                + ",\"ts\":" + Quote(Iso(now)) + "}";
        }

        static string Address(bool v6, ulong a, ulong b)
        {
            if (!v6) return new IPAddress((long)a).ToString();
            byte[] raw = new byte[16];
            BitConverter.GetBytes(a).CopyTo(raw, 0);
            BitConverter.GetBytes(b).CopyTo(raw, 8);
            return new IPAddress(raw).ToString();
        }

        static string ProcName(int pid)
        {
            if (pid <= 0) return null;
            if (pid == 4) return "System";
            DateTime now = DateTime.UtcNow;
            lock (Names)
            {
                KeyValuePair<DateTime, string> hit;
                if (Names.TryGetValue(pid, out hit) && (now - hit.Key).TotalSeconds < 20) return hit.Value;
                string name = null;
                IntPtr h = Native.OpenProcess(0x1000, false, pid);
                if (h != IntPtr.Zero)
                {
                    StringBuilder path = new StringBuilder(1024);
                    int size = path.Capacity;
                    if (Native.QueryFullProcessImageNameW(h, 0, path, ref size))
                    {
                        name = Path.GetFileName(path.ToString());
                        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                            name = name.Substring(0, name.Length - 4);
                    }
                    Native.CloseHandle(h);
                }
                if (Names.Count > 2000) Names.Clear();
                Names[pid] = new KeyValuePair<DateTime, string>(now, name);
                return name;
            }
        }

        // --- Sysmon, only when the user turned it on -------------------------

        const string SysmonLog = "Microsoft-Windows-Sysmon/Operational";
        const int MaxSysmonPerSec = 200;
        static EventLogWatcher sysmon;
        static string sysmonError = "";
        static long sysmonSecond;
        static int sysmonCount;
        static readonly EventLogPropertySelector Started = Fields("ProcessId", "Image", "ParentImage");
        static readonly EventLogPropertySelector Talked =
            Fields("ProcessId", "Image", "SourcePort", "DestinationIp", "DestinationPort");

        static EventLogPropertySelector Fields(params string[] names)
        {
            string[] paths = new string[names.Length];
            for (int i = 0; i < names.Length; i++) paths[i] = "Event/EventData/Data[@Name='" + names[i] + "']";
            return new EventLogPropertySelector(paths);
        }

        static void StartSysmon()
        {
            if (sysmon != null) return;
            EventLogWatcher w = null;
            try
            {
                // Only process starts (1) and connections (3), and only new ones. Never command lines.
                w = new EventLogWatcher(new EventLogQuery(SysmonLog, PathType.LogName, "*[System[(EventID=1 or EventID=3)]]"));
                w.EventRecordWritten += OnSysmon;
                w.Enabled = true;
                sysmon = w;
                sysmonError = "";
            }
            catch (Exception e)
            {
                if (w != null) w.Dispose();
                sysmonError = e is EventLogNotFoundException ? "Sysmon is not installed on this PC."
                    : "Windows would not open Sysmon's log.";
            }
        }

        static void StopSysmon()
        {
            EventLogWatcher w = sysmon;
            sysmon = null;
            sysmonError = "";
            if (w == null) return;
            try { w.Enabled = false; w.Dispose(); } catch (Exception) { }
        }

        static void OnSysmon(object sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                using (EventLogRecord r = e.EventRecord as EventLogRecord)
                {
                    if (r == null) return;
                    long second = DateTime.UtcNow.Ticks / TimeSpan.TicksPerSecond;
                    lock (Gate)
                    {
                        if (second != sysmonSecond) { sysmonSecond = second; sysmonCount = 0; }
                        if (++sysmonCount > MaxSysmonPerSec) return;
                    }
                    string line;
                    if (r.Id == 1)
                    {
                        IList<object> v = r.GetPropertyValues(Started);
                        line = "{\"t\":\"started\",\"pid\":" + Num(Convert.ToInt64(v[0], CultureInfo.InvariantCulture))
                            + ",\"exe\":" + Quote(v[1] as string) + ",\"parent\":" + Quote(v[2] as string) + "}";
                    }
                    else
                    {
                        IList<object> v = r.GetPropertyValues(Talked);
                        line = "{\"t\":\"talked\",\"pid\":" + Num(Convert.ToInt64(v[0], CultureInfo.InvariantCulture))
                            + ",\"exe\":" + Quote(v[1] as string)
                            + ",\"local_port\":" + Num(Convert.ToInt64(v[2], CultureInfo.InvariantCulture))
                            + ",\"remote_ip\":" + Quote(Convert.ToString(v[3], CultureInfo.InvariantCulture))
                            + ",\"remote_port\":" + Num(Convert.ToInt64(v[4], CultureInfo.InvariantCulture)) + "}";
                    }
                    lock (Gate) Push(line);
                }
            }
            catch (Exception) { } // one odd entry must not end the helper
        }

        // --- once a second -------------------------------------------------

        static void Tick()
        {
            DateTime now = DateTime.UtcNow;
            double dt = (now - lastTick).TotalSeconds;
            if (dt < 1.0) return;
            lastTick = now;
            lock (Gate)
            {
                foreach (KeyValuePair<FlowKey, Flow> e in Flows)
                {
                    if (!e.Value.Dirty) continue;
                    e.Value.Dirty = false;
                    Push(TcpLine("bytes", e.Key, e.Value, now));
                }
                if (Flows.Count > MaxFlows)
                {
                    List<KeyValuePair<FlowKey, Flow>> all = new List<KeyValuePair<FlowKey, Flow>>(Flows);
                    all.Sort(delegate(KeyValuePair<FlowKey, Flow> a, KeyValuePair<FlowKey, Flow> b)
                    { return a.Value.Seen.CompareTo(b.Value.Seen); });
                    for (int i = 0; i < all.Count - MaxFlows / 2; i++) Flows.Remove(all[i].Key);
                }
            }
            long seen = eventsSeen;
            TimeSpan cpu = Process.GetCurrentProcess().TotalProcessorTime;
            double share = lastCpu == TimeSpan.Zero ? 0 : (cpu - lastCpu).TotalSeconds / dt;
            eventRate = (int)((seen - lastSeen) / dt);
            lastSeen = seen;
            lastCpu = cpu;
            if (!tcpOn)
            {
                hotRate = hotCpu = 0;
                if (trips > 0 && StartTcp()) SendStatus();
                return;
            }
            hotRate = eventRate > MaxEventsPerSec ? hotRate + 1 : 0;
            hotCpu = share > MaxCpuShare ? hotCpu + 1 : 0;
            if (hotRate < 3 && hotCpu < 10) return;
            string why = hotRate >= 3 ? eventRate + " events a second" : (int)(share * 100) + "% of a processor core";
            StopTcp();
            trips++;
            pausedAt = now;
            hotRate = hotCpu = 0;
            tcpError = "Paused live connection details to protect the PC (" + why + "). Connections still update. "
                + (trips >= 3 ? "It stays off until live DNS is turned on again."
                              : "It tries again in " + (PauseSec * trips / 60) + " minutes.");
            SendStatus();
        }

        // --- pipe ----------------------------------------------------------

        static NamedPipeServerStream NewPipe(string clientSid, string pipeName)
        {
            PipeSecurity sec = new PipeSecurity();
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier client = string.IsNullOrEmpty(clientSid)
                ? WindowsIdentity.GetCurrent().User : new SecurityIdentifier(clientSid);
            sec.AddAccessRule(new PipeAccessRule(admins, PipeAccessRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
            // CreateNewInstance is part of an ordinary "open for writing"; one instance is the limit anyway.
            sec.AddAccessRule(new PipeAccessRule(client,
                PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance, AccessControlType.Allow));
            // TrafficWatch checks this owner; an ordinary program cannot set it.
            sec.SetOwner(admins);
            // One instance also means: fail if another program made this pipe first.
            return new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 65536, 65536, sec);
        }

        static void Serve(Process parent, int parentPid, string clientSid, string pipeName)
        {
            DateTime alone = DateTime.UtcNow;
            using (NamedPipeServerStream pipe = NewPipe(clientSid, pipeName))
            {
                while (!stopping && !parent.HasExited)
                {
                    IAsyncResult wait = pipe.BeginWaitForConnection(null, null);
                    while (!wait.AsyncWaitHandle.WaitOne(500))
                    {
                        Tick();
                        if (stopping || parent.HasExited) return;
                        if ((DateTime.UtcNow - alone).TotalSeconds > IdleExitSec) return;
                    }
                    try
                    {
                        pipe.EndWaitForConnection(wait);
                        // The names of sites people visit are private: only TrafficWatch may listen.
                        uint pid;
                        if (Native.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out pid) && pid == (uint)parentPid)
                            Talk(pipe, parent);
                    }
                    catch (IOException) { }
                    catch (TimeoutException) { }
                    try { pipe.Disconnect(); } catch (Exception) { }
                    alone = DateTime.UtcNow;
                }
            }
        }

        static void Talk(NamedPipeServerStream pipe, Process parent)
        {
            byte[] buf = new byte[4096];
            StringBuilder text = new StringBuilder();
            SendStatus();
            IAsyncResult read = pipe.BeginRead(buf, 0, buf.Length, null, null);
            while (!parent.HasExited)
            {
                if (read.AsyncWaitHandle.WaitOne(400))
                {
                    int n = pipe.EndRead(read);
                    if (n == 0) return;
                    text.Append(Encoding.ASCII.GetString(buf, 0, n));
                    int nl;
                    while ((nl = text.ToString().IndexOf('\n')) >= 0)
                    {
                        Command(text.ToString(0, nl));
                        text.Remove(0, nl + 1);
                    }
                    if (text.Length > 4096) return;
                    read = pipe.BeginRead(buf, 0, buf.Length, null, null);
                }
                Tick();
                Flush(pipe);
                if (stopping) return;
            }
        }

        static void Flush(NamedPipeServerStream pipe)
        {
            StringBuilder all = new StringBuilder();
            lock (Gate) while (Pending.Count > 0) all.Append(Pending.Dequeue()).Append('\n');
            if (all.Length == 0) return;
            byte[] raw = Encoding.UTF8.GetBytes(all.ToString());
            IAsyncResult w = pipe.BeginWrite(raw, 0, raw.Length, null, null);
            if (!w.AsyncWaitHandle.WaitOne(5000)) throw new TimeoutException();
            pipe.EndWrite(w);
        }

        static void Command(string line)
        {
            // The whole vocabulary. Nothing here takes an argument.
            if (line.Contains("\"op\":\"dns_start\"") || line.Contains("\"op\":\"tcp_start\"")) { StartTcp(); SendStatus(); }
            else if (line.Contains("\"op\":\"tcp_stop\"")) { StopTcp(); SendStatus(); }
            else if (line.Contains("\"op\":\"sysmon_start\"")) { StartSysmon(); SendStatus(); }
            else if (line.Contains("\"op\":\"sysmon_stop\"")) { StopSysmon(); SendStatus(); }
            else if (line.Contains("\"op\":\"status\"")) SendStatus();
            else if (line.Contains("\"op\":\"ping\"")) lock (Gate) Push("{\"t\":\"pong\"}");
            else if (line.Contains("\"op\":\"shutdown\"")) stopping = true;
        }

        static void SendStatus()
        {
            lock (Gate)
                Push("{\"t\":\"status\",\"elevated\":true,\"dns\":" + Bool(dnsOn) + ",\"log_enabled\":" + Bool(dnsOn)
                    + ",\"limited\":" + Bool(!dnsOn) + ",\"events\":" + Num(dnsCount)
                    + ",\"last_error\":" + Quote(lastError) + ",\"tcp\":" + Bool(tcpOn)
                    + ",\"tcp_source\":" + Quote(tcpOn ? "etw" : "none") + ",\"tcp_events\":" + Num(tcpCount)
                    + ",\"tcp_limited\":" + Bool(!tcpOn) + ",\"tcp_error\":" + Quote(tcpError)
                    + ",\"dropped\":" + Num(dropped) + ",\"storm_trips\":" + Num(trips)
                    + ",\"sysmon\":" + Bool(sysmon != null) + ",\"sysmon_error\":" + Quote(sysmonError)
                    + ",\"event_rate\":" + Num(eventRate) + "}");
        }

        // --- text ----------------------------------------------------------

        static string Num(long n) { return n.ToString(CultureInfo.InvariantCulture); }
        static string Bool(bool b) { return b ? "true" : "false"; }
        static string Iso(DateTime t) { return t.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture); }

        static string Quote(string s)
        {
            if (s == null) return "null";
            StringBuilder b = new StringBuilder("\"");
            foreach (char c in s.Length > 512 ? s.Substring(0, 512) : s)
            {
                if (c == '"' || c == '\\') b.Append('\\').Append(c);
                else if (c < ' ' || c > '~') b.Append("\\u").Append(((int)c).ToString("x4"));
                else b.Append(c);
            }
            return b.Append('"').ToString();
        }
    }

    static class Native
    {
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void EventCallback(IntPtr record);

        [StructLayout(LayoutKind.Sequential)]
        public struct TraceProperties
        {
            public uint WnodeSize, ProviderId;
            public ulong HistoricalContext;
            public long TimeStamp;
            public Guid Id;
            public uint ClientContext, WnodeFlags;
            public uint BufferSizeKb, MinimumBuffers, MaximumBuffers, MaximumFileSize, LogFileMode, FlushTimer;
            public uint EnableFlags, AgeLimit, NumberOfBuffers, FreeBuffers, EventsLost, BuffersWritten;
            public uint LogBuffersLost, RealTimeBuffersLost;
            public IntPtr LoggerThreadId;
            public uint LogFileNameOffset, LoggerNameOffset;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct EnableParameters
        {
            public uint Version, EnableProperty, ControlFlags;
            public Guid SourceId;
            public IntPtr FilterDesc;
            public uint FilterDescCount;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct LogFile
        {
            [MarshalAs(UnmanagedType.LPWStr)] public string LogFileName;
            [MarshalAs(UnmanagedType.LPWStr)] public string LoggerName;
            public long CurrentTime;
            public uint BuffersRead, ProcessTraceMode;
            // EVENT_TRACE CurrentEvent
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 7)] public ulong[] EventHeader;
            public Guid ParentGuid;
            public IntPtr MofData;
            public uint MofLength, ClientContext;
            // TRACE_LOGFILE_HEADER
            public uint HBufferSize, HVersion, HProviderVersion, HProcessors;
            public long HEndTime;
            public uint HTimerResolution, HMaximumFileSize, HLogFileMode, HBuffersWritten;
            public Guid HInstance;
            public IntPtr HLoggerName, HLogFileName;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 43)] public uint[] HTimeZone;
            public long HBootTime, HPerfFreq, HStartTime;
            public uint HReservedFlags, HBuffersLost;
            // rest of EVENT_TRACE_LOGFILEW
            public IntPtr BufferCallback;
            public uint BufferSize, Filled, EventsLost;
            public EventCallback EventRecordCallback;
            public uint IsKernelTrace;
            public IntPtr Context;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int StartTraceW(out ulong handle, string name, IntPtr properties);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int ControlTraceW(ulong handle, string name, IntPtr properties, uint code);
        [DllImport("advapi32.dll")]
        public static extern int EnableTraceEx2(ulong handle, ref Guid provider, uint code, byte level,
            ulong anyKeyword, ulong allKeyword, uint timeout, ref EnableParameters parameters);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern ulong OpenTraceW(ref LogFile log);
        [DllImport("advapi32.dll")]
        public static extern int ProcessTrace(ulong[] handles, uint count, IntPtr start, IntPtr end);
        [DllImport("advapi32.dll")]
        public static extern int CloseTrace(ulong handle);
        [DllImport("kernel32.dll")]
        public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder path, ref int size);
        [DllImport("kernel32.dll")]
        public static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);
    }
}
