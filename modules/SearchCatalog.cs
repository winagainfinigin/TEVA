using System;
using System.Runtime.InteropServices;
namespace TevaSearch {
 [ComImport,Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF50"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
 public interface ICatalog {
  void get_Name(out IntPtr name);
  void GetParameter([MarshalAs(UnmanagedType.LPWStr)] string name,out IntPtr value);
  void SetParameter([MarshalAs(UnmanagedType.LPWStr)] string name,IntPtr value);
  void GetCatalogStatus(out int status,out int reason);
  void Reset();
 }
 [ComImport,Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF69"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
 public interface IManager {
  void GetIndexerVersionStr(out IntPtr value);
  void GetIndexerVersion(out uint major,out uint minor);
  void GetParameter([MarshalAs(UnmanagedType.LPWStr)] string name,out IntPtr value);
  void SetParameter([MarshalAs(UnmanagedType.LPWStr)] string name,IntPtr value);
  void get_ProxyName(out IntPtr value);
  void get_BypassList(out IntPtr value);
  void SetProxy(int access,[MarshalAs(UnmanagedType.Bool)] bool bypass,uint port,[MarshalAs(UnmanagedType.LPWStr)] string proxy,[MarshalAs(UnmanagedType.LPWStr)] string list);
  void GetCatalog([MarshalAs(UnmanagedType.LPWStr)] string name,[MarshalAs(UnmanagedType.Interface)] out ICatalog catalog);
 }
 public static class Search {
  public static string Run(bool reset) {
   object manager=null; ICatalog catalog=null;
   try {
    manager=Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("7D096C5F-AC08-4f1f-BEB7-5C22C517CE39")));
    ((IManager)manager).GetCatalog("SystemIndex",out catalog);
    int state,reason; catalog.GetCatalogStatus(out state,out reason);
    if (reset) {
     if (state!=0) return "TEVA_SEARCH_BUSY:"+state+":"+reason;
     catalog.Reset(); return "TEVA_SEARCH_RESET_ACCEPTED";
    }
    return "TEVA_SEARCH_STATUS:"+state+":"+reason;
   } finally {
    if (catalog!=null) Marshal.ReleaseComObject(catalog);
    if (manager!=null) Marshal.ReleaseComObject(manager);
   }
  }
 }
}
