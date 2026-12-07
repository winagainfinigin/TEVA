using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.ComponentModel;
namespace Teva {
 public static class MsiNative {
  [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint MsiGetProductInfoExW(string product,string sid,uint context,string property,StringBuilder value,ref uint count);
  [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint MsiSourceListEnumSourcesW(string product,string sid,uint context,uint options,uint index,StringBuilder value,ref uint count);
  [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int MsiGetComponentPathExW(string product,string component,string sid,uint context,StringBuilder path,ref uint count);
  public static string Component(string product,string component) {
   uint n=32768;StringBuilder s=new StringBuilder((int)n);int r=MsiGetComponentPathExW(product,component,null,4,s,ref n);return (r==3||r==0)&&s.Length>0?s.ToString():null;
  }
  public static string Info(string product,string property) {
   uint n=32768;StringBuilder s=new StringBuilder((int)n);uint r=MsiGetProductInfoExW(product,null,4,property,s,ref n);if(r!=0)throw new Win32Exception((int)r);return s.ToString();
  }
  [DllImport("msi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint MsiSourceListGetInfoW(string product,string sid,uint context,uint options,string property,StringBuilder value,ref uint count);
  public static string SourceInfo(string product,string property) {
   uint n=32768;StringBuilder s=new StringBuilder((int)n);uint r=MsiSourceListGetInfoW(product,null,4,0,property,s,ref n);if(r!=0)throw new Win32Exception((int)r);return s.ToString();
  }
  public static string[] Sources(string product,uint type) {
   List<string> list=new List<string>();for(uint i=0;i<32;i++){uint n=32768;StringBuilder s=new StringBuilder((int)n);uint r=MsiSourceListEnumSourcesW(product,null,4,type,i,s,ref n);if(r==259)break;if(r!=0)throw new Win32Exception((int)r);list.Add(s.ToString());}return list.ToArray();
  }
 }
}
