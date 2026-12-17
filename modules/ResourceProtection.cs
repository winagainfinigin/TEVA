using System;
using System.Runtime.InteropServices;
namespace Teva {
    // Read-only Windows Resource Protection membership; false is not proof of optionality.
    public static class ResourceProtection {
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("sfc.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SfcIsFileProtected(IntPtr handle, string path);
        public static bool IsProtected(string path) { return SfcIsFileProtected(IntPtr.Zero, path); }
    }
}
