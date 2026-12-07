using System;
using System.Runtime.InteropServices;
namespace Teva {
 public static class HostManagement {
  [DllImport("netapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint NetGetJoinInformation(string server,out IntPtr name,out int status);
  [DllImport("netapi32.dll")] static extern uint NetApiBufferFree(IntPtr buffer);
  [DllImport("netapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int NetGetAadJoinInformation(string tenant,out IntPtr info);
  [DllImport("netapi32.dll")] static extern void NetFreeAadJoinInformation(IntPtr info);
  [DllImport("mdmregistration.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int IsDeviceRegisteredWithManagement([MarshalAs(UnmanagedType.Bool)] out bool registered,uint cch,string upn);
  public static string Mdm() {try {bool registered;int hr=IsDeviceRegisteredWithManagement(out registered,0,null);return hr==0?(registered?"Managed":"NoMarkersDetected"):"Unknown";}catch(EntryPointNotFoundException){return "Unknown";}catch(DllNotFoundException){return "Unknown";}}
  public static string Join() {
   IntPtr p=IntPtr.Zero;int status;
   try{uint r=NetGetJoinInformation(null,out p,out status);if(r!=0)return "Unknown";if(status==3)return "Managed";if(status!=1&&status!=2)return "Unknown";}finally{if(p!=IntPtr.Zero)NetApiBufferFree(p);}
   p=IntPtr.Zero;try{int r=NetGetAadJoinInformation(null,out p);if(r!=0)return "Unknown";if(p==IntPtr.Zero)return "NoMarkersDetected";int kind=Marshal.ReadInt32(p);return kind==1?"Managed":kind==2?"NoMarkersDetected":"Unknown";}catch(EntryPointNotFoundException){return "Unknown";}finally{if(p!=IntPtr.Zero)NetFreeAadJoinInformation(p);}
  }
 }
}
