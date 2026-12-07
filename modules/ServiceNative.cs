using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace Teva {
 public static class ServiceNative {
  [StructLayout(LayoutKind.Sequential)] public struct Status { public uint Type,State,Accepted,ExitCode,Specific,Checkpoint,WaitHint,Pid,Flags; }
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr manager,string name,uint access);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceStatusEx(IntPtr service,int level,out Status status,uint length,out uint needed);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool CloseServiceHandle(IntPtr handle);
  public static Status Query(string name) {
   IntPtr manager=OpenSCManager(null,null,1), service=IntPtr.Zero;
   if(manager==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
   try {service=OpenService(manager,name,4);if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
    Status status;uint needed;if(!QueryServiceStatusEx(service,0,out status,(uint)Marshal.SizeOf(typeof(Status)),out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());return status;
   } finally {if(service!=IntPtr.Zero)CloseServiceHandle(service);CloseServiceHandle(manager);}
  }
 }
}
