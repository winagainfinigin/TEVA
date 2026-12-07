using System;
using System.Runtime.InteropServices;
namespace Teva {
 public static class TokenAccess {
  [StructLayout(LayoutKind.Sequential)] public struct Mapping { public uint Read,Write,Execute,All; }
  [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr h,out long creation,out long exit,out long kernel,out long user);
  public static Result ConfirmProcess(uint pid,long expected) {
   IntPtr p=OpenProcess(0x1000,false,pid);if(p==IntPtr.Zero)return Failure("ConfirmOpenProcess",Marshal.GetLastWin32Error());
   try {long c,e,k,u;if(!GetProcessTimes(p,out c,out e,out k,out u))return Failure("ConfirmGetProcessTimes",Marshal.GetLastWin32Error());
    if(c!=expected||e!=0)return Failure("ProcessIdentityChanged",0);return new Result{State="MATCH",Stage="ConfirmProcess",Creation=c};
   }finally{CloseHandle(p);}
  }
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool DuplicateToken(IntPtr token,int level,out IntPtr result);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool CheckTokenMembership(IntPtr token,byte[] sid,out bool member);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool AccessCheck(byte[] sd,IntPtr token,uint desired,ref Mapping mapping,IntPtr privileges,ref uint length,out uint granted,[MarshalAs(UnmanagedType.Bool)]out bool status);
  [StructLayout(LayoutKind.Sequential)] struct Luid { public uint Low; public int High; }
  [StructLayout(LayoutKind.Sequential)] struct Privileges { public uint Count; public Luid Id; public uint Attributes; }
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LookupPrivilegeValue(string system,string name,out Luid id);
  [DllImport("advapi32.dll",SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token,bool disable,ref Privileges state,uint length,out Privileges previous,out uint returned);
  [DllImport("advapi32.dll",EntryPoint="AdjustTokenPrivileges",SetLastError=true)] static extern bool RestorePrivileges(IntPtr token,bool disable,ref Privileges state,uint length,IntPtr previous,IntPtr returned);
  // This is an isolated probe worker, never an impersonation or memory-access path.
  // Windows documents the privilege requirement for cross-account OpenProcessToken.
  // Do not grant privileges, alter policy, or try to bypass protected processes.
  public static Result CheckWithExistingPrivilege(uint pid,byte[] sd,byte[] sid,bool registry) {
   IntPtr self=IntPtr.Zero;Privileges prior=new Privileges();bool changed=false;Result result=null;
   try {
    if(!OpenProcessToken(GetCurrentProcess(),0x28,out self))return Failure("OpenOwnPrivilegeToken",Marshal.GetLastWin32Error());
    Luid id;if(!LookupPrivilegeValue(null,"SeDebugPrivilege",out id))return Failure("LookupExistingPrivilege",Marshal.GetLastWin32Error());
    Privileges next=new Privileges{Count=1,Id=id,Attributes=2};uint n;
    bool ok=AdjustTokenPrivileges(self,false,ref next,(uint)Marshal.SizeOf(typeof(Privileges)),out prior,out n);int error=Marshal.GetLastWin32Error();
    if(!ok||error!=0)return Failure("EnableExistingPrivilege",error);
    changed=prior.Count!=0;result=Check(pid,sd,sid,registry);result.Stage="ScopedPrivilege/"+result.Stage;
   }finally{
    if(self!=IntPtr.Zero){
     if(changed&&!RestorePrivileges(self,false,ref prior,0,IntPtr.Zero,IntPtr.Zero))result=Failure("RestoreOwnPrivilege",Marshal.GetLastWin32Error());
     CloseHandle(self);
    }
   }
   return result;
  }
  public sealed class Result { public string State {get;set;} public string Stage {get;set;} public int Win32 {get;set;} public bool ServiceSidMember {get;set;} public uint Granted {get;set;} public long Creation {get;set;} }
  public static Result Failure(string stage,int code) {return new Result{State="UNKNOWN",Stage=stage,Win32=code};}
  public static Result Decision(bool allowed,bool member,uint granted) {return new Result{State=allowed?"ALLOW":"DENY",Stage="AccessCheck",ServiceSidMember=member,Granted=granted};}
  public static Result Check(uint pid,byte[] sd,byte[] sid,bool registry) {
   IntPtr p=IntPtr.Zero,t=IntPtr.Zero,d=IntPtr.Zero,buf=IntPtr.Zero;
   try {
    p=OpenProcess(0x1000,false,pid);if(p==IntPtr.Zero)return Failure("OpenProcess",Marshal.GetLastWin32Error());
    long creation,exit,kernel,user;if(!GetProcessTimes(p,out creation,out exit,out kernel,out user))return Failure("GetProcessTimes",Marshal.GetLastWin32Error());
    if(exit!=0)return Failure("ProcessExited",0);
    if(!OpenProcessToken(p,0x000A,out t))return Failure("OpenProcessToken",Marshal.GetLastWin32Error());
    if(!DuplicateToken(t,2,out d))return Failure("DuplicateToken",Marshal.GetLastWin32Error());
    bool member=false;if(!CheckTokenMembership(d,sid,out member))return Failure("CheckTokenMembership",Marshal.GetLastWin32Error());
    Mapping map=new Mapping();
    if(registry){map.Read=0x20019;map.Write=0x20006;map.Execute=0x20019;map.All=0xF003F;}
    else{map.Read=0x120089;map.Write=0x120116;map.Execute=0x1200A0;map.All=0x1F01FF;}
    uint len=1024,granted;bool allowed;buf=Marshal.AllocHGlobal((int)len);
    bool ok=AccessCheck(sd,d,map.Read,ref map,buf,ref len,out granted,out allowed);int err=ok?0:Marshal.GetLastWin32Error();
    if(!ok&&err==122&&len>1024&&len<=65536){Marshal.FreeHGlobal(buf);buf=IntPtr.Zero;buf=Marshal.AllocHGlobal((int)len);ok=AccessCheck(sd,d,map.Read,ref map,buf,ref len,out granted,out allowed);err=ok?0:Marshal.GetLastWin32Error();}
    if(!ok)return Failure("AccessCheck",err);
    Result result=Decision(allowed,member,granted);result.Creation=creation;return result;
   } finally{if(buf!=IntPtr.Zero)Marshal.FreeHGlobal(buf);if(d!=IntPtr.Zero)CloseHandle(d);if(t!=IntPtr.Zero)CloseHandle(t);if(p!=IntPtr.Zero)CloseHandle(p);}
  }
 }
}
