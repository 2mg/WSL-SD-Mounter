using System;
using System.IO;
using System.Runtime.InteropServices;

class Mounter {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetDllDirectory(string lpPathName);

    [DllImport("python313.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Unicode)]
    static extern int Py_Main(int argc, string[] argv);

    [STAThread]
    static int Main(string[] args) {
        string baseDir = AppDomain.CurrentDomain.BaseDirectory;
        Directory.SetCurrentDirectory(baseDir);
        SetDllDirectory(Path.Combine(baseDir, "runtime"));
        string[] pyArgs = new string[args.Length + 2];
        pyArgs[0] = Path.Combine(baseDir, "WSL-SD-Mounter.exe");
        pyArgs[1] = Path.Combine(baseDir, "WSL-SD-Mounter.py");
        Array.Copy(args, 0, pyArgs, 2, args.Length);
        return Py_Main(pyArgs.Length, pyArgs);
    }
}
