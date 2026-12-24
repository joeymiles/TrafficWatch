/* The program inside TrafficWatch.app. It runs the app with the Python that
 * comes in the same bundle, so that macOS shows Traffic Watch, not Python, in
 * the Dock and in permission windows. It reads no environment variables and no
 * other Python, and writes nothing into the bundle, which would break its
 * signature. */
#include <Python.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdlib.h>
#include <string.h>

static void inside(char *out, const char *contents, const char *rest) {
    snprintf(out, PATH_MAX, "%s/%s", contents, rest);
}

int main(int argc, char **argv) {
    char raw[PATH_MAX], contents[PATH_MAX], home[PATH_MAX], python[PATH_MAX], script[PATH_MAX];
    uint32_t size = sizeof raw;
    if (_NSGetExecutablePath(raw, &size) != 0 || !realpath(raw, contents)) return 1;
    for (int up = 0; up < 2; up++) { /* Contents/MacOS/TrafficWatch */
        char *slash = strrchr(contents, '/');
        if (!slash) return 1;
        *slash = 0;
    }
    inside(home, contents, "Resources/python");
    inside(python, contents, "Resources/python/bin/python3");
    inside(script, contents, "Resources/app/desktop.py");

    PyConfig config;
    PyConfig_InitIsolatedConfig(&config);
    config.write_bytecode = 0;
    argv[0] = script;
    PyStatus status = PyConfig_SetBytesString(&config, &config.home, home);
    if (!PyStatus_Exception(status)) status = PyConfig_SetBytesString(&config, &config.executable, python);
    if (!PyStatus_Exception(status)) status = PyConfig_SetBytesString(&config, &config.run_filename, script);
    if (!PyStatus_Exception(status)) status = PyConfig_SetBytesArgv(&config, argc, argv);
    if (!PyStatus_Exception(status)) status = Py_InitializeFromConfig(&config);
    PyConfig_Clear(&config);
    if (PyStatus_Exception(status)) Py_ExitStatusException(status);
    return Py_RunMain();
}
