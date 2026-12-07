using System;
using System.Runtime.InteropServices;
public static class TevaPdhV1 {
    [DllImport("pdh.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] public static extern uint PdhOpenQueryW(string source, UIntPtr user, out IntPtr query);
    [DllImport("pdh.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] public static extern uint PdhAddEnglishCounterW(IntPtr query, string path, UIntPtr user, out IntPtr counter);
    [DllImport("pdh.dll")] public static extern uint PdhCollectQueryData(IntPtr query);
    [DllImport("pdh.dll")] public static extern uint PdhCloseQuery(IntPtr query);
    [StructLayout(LayoutKind.Sequential)] public struct Raw { public uint Status; public uint TimeLow; public uint TimeHigh; public long First; public long Second; public uint Multi; }
    [DllImport("pdh.dll")] public static extern uint PdhGetRawCounterValue(IntPtr counter, out uint type, out Raw value);
    public static string Probe(string path) {
        IntPtr q,c; uint t; Raw raw;
        uint s=PdhOpenQueryW(null,UIntPtr.Zero,out q); if(s!=0)return s.ToString("X8");
        try { s=PdhAddEnglishCounterW(q,path,UIntPtr.Zero,out c); if(s!=0)return s.ToString("X8");
            s=PdhCollectQueryData(q); if(s!=0)return s.ToString("X8");
            s=PdhGetRawCounterValue(c,out t,out raw); if(s!=0)return s.ToString("X8");
            return raw.Status.ToString("X8");
        } finally {PdhCloseQuery(q);}
    }
}
