using System;
using System.Runtime.InteropServices;
namespace Teva {
    // Read-only provider availability; never enumerate, open, create, export or delete keys.
    public static class CryptoNative {
        [DllImport("ncrypt.dll", CharSet=CharSet.Unicode)]
        private static extern int NCryptOpenStorageProvider(out IntPtr handle, string name, uint flags);
        [DllImport("ncrypt.dll")]
        private static extern int NCryptFreeObject(IntPtr handle);
        public static uint Probe(bool platform) {
            IntPtr handle = IntPtr.Zero;
            try {
                int result = NCryptOpenStorageProvider(out handle, platform ? "Microsoft Platform Crypto Provider" : "Microsoft Software Key Storage Provider", 0);
                return unchecked((uint)result);
            } finally { if (handle != IntPtr.Zero) NCryptFreeObject(handle); }
        }
    }
}
