use serde::Serialize;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Registry,
    Process,
    Thread,
    Module,
    Memory,
    Network,
    Mutex,
    System,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Registry => "registry",
            Kind::Process => "process",
            Kind::Thread => "thread",
            Kind::Module => "module",
            Kind::Memory => "memory",
            Kind::Network => "network",
            Kind::Mutex => "mutex",
            Kind::System => "system",
        }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Event {
    pub step: u64,
    pub kind: Kind,
    pub op: String,
    pub target: String,
    pub detail: String,
}

pub const MAX_EVENTS: usize = 50_000;

#[derive(Default)]
pub struct Watchdog {
    events: Vec<Event>,
    dropped: u64,
}

impl Watchdog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, step: u64, kind: Kind, op: &str, target: String, detail: String) {
        if self.events.len() >= MAX_EVENTS {
            self.dropped += 1;
            return;
        }
        self.events.push(Event { step, kind, op: op.to_string(), target, detail });
    }

    pub fn observe_api(&mut self, step: u64, name: &str, args: &str, ret: &str) -> bool {
        let Some(kind) = classify(name) else { return false };
        let detail = if ret.is_empty() { String::new() } else { format!("-> {ret}") };
        self.record(step, kind, name, args.to_string(), detail);
        true
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn counts(&self) -> Vec<(Kind, usize)> {
        let mut out: Vec<(Kind, usize)> = Vec::new();
        for e in &self.events {
            if let Some(slot) = out.iter_mut().find(|(k, _)| *k == e.kind) {
                slot.1 += 1;
            } else {
                out.push((e.kind, 1));
            }
        }
        out
    }

    pub fn summary_line(&self) -> String {
        let mut parts: Vec<String> = self.counts().iter().map(|(k, n)| format!("{n} {}", k.label())).collect();
        if self.dropped > 0 {
            parts.push(format!("{} dropped past the {} event cap", self.dropped, MAX_EVENTS));
        }
        parts.join(", ")
    }

    pub fn render(events: &[Event]) -> Vec<String> {
        events
            .iter()
            .map(|e| {
                let mut line = format!("[{:>9}] {:<8} {}", e.step, e.kind.label(), e.op);
                if !e.target.is_empty() {
                    line.push_str("  ");
                    line.push_str(&e.target);
                }
                if !e.detail.is_empty() {
                    line.push_str("  ");
                    line.push_str(&e.detail);
                }
                line
            })
            .collect()
    }
}

pub fn classify(name: &str) -> Option<Kind> {
    let base = name.trim_end_matches(['A', 'W']);
    let n = base.to_ascii_lowercase();
    Some(match n.as_str() {
        "createfile" | "readfile" | "readfileex" | "writefile" | "writefileex" | "deletefile" | "copyfile"
        | "copyfile2" | "copyfileex" | "movefile" | "movefileex" | "movefilewithprogress" | "replacefile"
        | "getfileattributes" | "getfileattributesex" | "setfileattributes" | "createdirectory" | "createdirectoryex"
        | "removedirectory" | "findfirstfile" | "findfirstfileex" | "findnextfile" | "getfilesize" | "getfilesizeex"
        | "setfilepointer" | "setfilepointerex" | "setendoffile" | "setfiletime" | "flushfilebuffers" | "lockfile"
        | "unlockfile" | "gettemppath" | "gettempfilename" | "getfullpathname" | "getshortpathname" | "getlongpathname"
        | "getcurrentdirectory" | "setcurrentdirectory" | "createhardlink" | "getdiskfreespace" | "getdiskfreespaceex"
        | "getvolumepathname" | "getvolumeinformation" | "querydosdevice" | "getlogicaldrives" | "getlogicaldrivestrings"
        | "getdrivetype" | "ntcreatefile" | "ntopenfile" | "ntreadfile" | "ntwritefile" | "ntdeletefile"
        | "ntqueryinformationfile" | "ntsetinformationfile" | "ntquerydirectoryfile" | "ntqueryattributesfile" => Kind::File,
        "regopenkey" | "regopenkeyex" | "regcreatekey" | "regcreatekeyex" | "regsetvalue" | "regsetvalueex"
        | "regqueryvalue" | "regqueryvalueex" | "reggetvalue" | "regdeletekey" | "regdeletevalue" | "regclosekey"
        | "regenumkey" | "regenumkeyex" | "regenumvalue" | "regflushkey" | "regqueryinfokey" | "regloadkey"
        | "regunloadkey" | "regsavekey" | "regrestorekey" | "ntopenkey" | "ntcreatekey" | "ntsetvaluekey"
        | "ntqueryvaluekey" | "ntdeletekey" | "ntdeletevaluekey" | "ntenumeratekey" | "ntenumeratevaluekey"
        | "ntquerykey" | "ntflushkey" => Kind::Registry,
        "createprocess" | "createprocessasuser" | "createprocesswithtoken" | "createprocesswithlogon" | "createprocessinternal"
        | "shellexecute" | "shellexecuteex" | "winexec" | "openprocess" | "terminateprocess" | "exitprocess"
        | "writeprocessmemory" | "readprocessmemory" | "virtualallocex" | "virtualprotectex" | "virtualfreeex"
        | "virtualqueryex" | "createremotethread" | "createremotethreadex" | "queueuserapc" | "createtoolhelp32snapshot"
        | "process32first" | "process32next" | "minidumpwritedump" | "ntcreateprocess" | "ntcreateprocessex"
        | "ntcreateuserprocess" | "ntterminateprocess" | "ntreadvirtualmemory" | "ntwritevirtualmemory" | "flushinstructioncache" => Kind::Process,
        "createthread" | "openthread" | "resumethread" | "suspendthread" | "terminatethread" | "exitthread"
        | "setthreadcontext" | "getthreadcontext" | "getthreadid" | "getcurrentthread" | "getcurrentthreadid"
        | "switchtothread" | "thread32first" | "thread32next" | "ntcreatethread" | "ntcreatethreadex" | "ntresumethread"
        | "ntsuspendthread" | "ntterminatethread" | "ntgetcontextthread" | "ntsetcontextthread" | "ntqueueapcthread"
        | "ntdelayexecution" => Kind::Thread,
        "loadlibrary" | "loadlibraryex" | "getmodulehandle" | "getmodulehandleex" | "getprocaddress" | "freelibrary"
        | "getmodulefilename" | "getmodulefile" | "module32first" | "module32next" | "ldrloaddll" | "ldrunloaddll"
        | "ldrgetprocedureaddress" | "ldrgetdllhandle" | "loadresource" | "findresource" | "findresourceex" | "sizeofresource" => Kind::Module,
        "virtualalloc" | "virtualprotect" | "virtualfree" | "virtualquery" | "heapcreate" | "heapalloc" | "heaprealloc"
        | "heapfree" | "heapdestroy" | "heapsize" | "heaplock" | "heapunlock" | "globalalloc" | "globalfree" | "globalrealloc"
        | "localalloc" | "localfree" | "localrealloc" | "createfilemapping" | "openfilemapping" | "mapviewoffile"
        | "mapviewoffileex" | "unmapviewoffile" | "isbadreadptr" | "isbadwriteptr" | "ntallocatevirtualmemory"
        | "ntprotectvirtualmemory" | "ntfreevirtualmemory" | "ntqueryvirtualmemory" | "ntcreatesection" | "ntopensection"
        | "ntmapviewofsection" | "ntunmapviewofsection" | "rtlallocateheap" | "rtlfreeheap" | "rtlcreateheap"
        | "rtlreallocateheap" | "rtlsizeheap" | "rtldestroyheap" => Kind::Memory,
        "internetopen" | "internetconnect" | "internetopenurl" | "internetreadfile" | "internetreadfileex"
        | "internetwritefile" | "internetqueryoption" | "internetsetoption" | "internetclosehandle" | "internetcrackurl"
        | "internetcombineurl" | "httpopenrequest" | "httpsendrequest" | "httpqueryinfo" | "httpendrequest"
        | "winhttpopen" | "winhttpconnect" | "winhttpopenrequest" | "winhttpsendrequest" | "winhttpreceiveresponse"
        | "winhttpreaddata" | "winhttpwritedata" | "winhttpqueryheaders" | "winhttpclosehandle" | "winhttpsetoption"
        | "wsastartup" | "wsacleanup" | "wsasocket" | "wsaconnect" | "wsasend" | "wsarecv" | "socket" | "connect"
        | "send" | "recv" | "sendto" | "recvfrom" | "bind" | "listen" | "accept" | "closesocket" | "shutdown"
        | "select" | "getaddrinfo" | "gethostbyname" | "gethostbyaddr" | "gethostname" | "dnsquery" | "urldownloadtofile"
        | "urldownloadtocachefile" | "getadaptersinfo" | "getadaptersaddresses" | "getipaddrtable" | "getsockname"
        | "getpeername" | "setsockopt" | "getsockopt" => Kind::Network,
        "createmutex" | "createmutexex" | "openmutex" | "releasemutex" | "createevent" | "createeventex" | "openevent"
        | "setevent" | "resetevent" | "pulseevent" | "createsemaphore" | "createsemaphoreex" | "opensemaphore"
        | "releasesemaphore" | "waitforsingleobject" | "waitforsingleobjectex" | "waitformultipleobjects"
        | "waitformultipleobjectsex" | "ntcreatemutant" | "ntopenmutant" | "ntcreateevent" | "ntopenevent"
        | "ntwaitforsingleobject" | "ntwaitformultipleobjects" | "ntcreatesemaphore" | "ntopensemaphore"
        | "ntreleasesemaphore" | "ntreleasemutant" => Kind::Mutex,
        "openscmanager" | "createservice" | "openservice" | "startservice" | "controlservice" | "deleteservice"
        | "enumservicesstatus" | "enumservicesstatusex" | "queryservicestatus" | "setwindowshookex" | "unhookwindowshookex"
        | "callnexthookex" | "getasynckeystate" | "getkeystate" | "getkeyboardstate" | "bitblt" | "stretchblt" | "getdc"
        | "getwindowdc" | "getforegroundwindow" | "getwindowtext" | "adjusttokenprivileges" | "openprocesstoken"
        | "openthreadtoken" | "lookupprivilegevalue" | "gettokeninformation" | "ntquerysysteminformation"
        | "ntqueryinformationprocess" | "ntqueryinformationthread" | "ntsetinformationprocess" | "ntsetinformationthread"
        | "ntclose" | "duplicatehandle" | "getcomputername" | "getusername" | "getversionex" | "getsysteminfo"
        | "getnativesysteminfo" | "isdebuggerpresent" | "checkremotedebuggerpresent" => Kind::System,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_the_request_kinds() {
        assert_eq!(classify("CreateFileW"), Some(Kind::File));
        assert_eq!(classify("WriteFile"), Some(Kind::File));
        assert_eq!(classify("RegSetValueExA"), Some(Kind::Registry));
        assert_eq!(classify("RegOpenKeyExW"), Some(Kind::Registry));
        assert_eq!(classify("CreateProcessW"), Some(Kind::Process));
        assert_eq!(classify("OpenProcess"), Some(Kind::Process));
        assert_eq!(classify("CreateThread"), Some(Kind::Thread));
        assert_eq!(classify("ResumeThread"), Some(Kind::Thread));
        assert_eq!(classify("LoadLibraryA"), Some(Kind::Module));
        assert_eq!(classify("GetProcAddress"), Some(Kind::Module));
        assert_eq!(classify("VirtualAlloc"), Some(Kind::Memory));
        assert_eq!(classify("NtProtectVirtualMemory"), Some(Kind::Memory));
        assert_eq!(classify("InternetConnectW"), Some(Kind::Network));
        assert_eq!(classify("connect"), Some(Kind::Network));
        assert_eq!(classify("CreateMutexA"), Some(Kind::Mutex));
        assert_eq!(classify("OpenSCManagerA"), Some(Kind::System));
        assert_eq!(classify("SetWindowsHookExA"), Some(Kind::System));
    }

    #[test]
    fn ignores_apis_outside_the_watched_kinds() {
        assert_eq!(classify("GetTickCount"), None);
        assert_eq!(classify("ExitProcess"), Some(Kind::Process));
        assert_eq!(classify("messageboxa"), None);
        assert_eq!(classify("SomeRandomExport"), None);
    }

    #[test]
    fn observe_api_records_step_kind_target_and_return() {
        let mut w = Watchdog::new();
        assert!(w.observe_api(41, "CreateFileW", "\"C:\\a.exe\", write", "handle 0x44"));
        assert!(!w.observe_api(42, "GetTickCount", "", "0x1"));
        assert_eq!(w.len(), 1);
        let e = &w.events()[0];
        assert_eq!(e.step, 41);
        assert_eq!(e.kind, Kind::File);
        assert_eq!(e.op, "CreateFileW");
        assert_eq!(e.target, "\"C:\\a.exe\", write");
        assert_eq!(e.detail, "-> handle 0x44");
    }

    #[test]
    fn events_stay_in_request_order() {
        let mut w = Watchdog::new();
        w.observe_api(1, "VirtualAlloc", "0x4000", "0x20000");
        w.observe_api(3, "CreateFileW", "\"x\"", "0x40");
        w.observe_api(2, "CreateMutexA", "\"m\"", "0x44");
        let kinds: Vec<Kind> = w.events().iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![Kind::Memory, Kind::File, Kind::Mutex]);
        let steps: Vec<u64> = w.events().iter().map(|e| e.step).collect();
        assert_eq!(steps, vec![1, 3, 2]);
    }

    #[test]
    fn render_lines_carry_step_kind_op_target_detail() {
        let mut w = Watchdog::new();
        w.observe_api(900, "RegSetValueExA", "HKCU\\..\\Run \"x\"", "ok");
        let lines = Watchdog::render(w.events());
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("900"), "{}", lines[0]);
        assert!(lines[0].contains("registry"), "{}", lines[0]);
        assert!(lines[0].contains("RegSetValueExA"), "{}", lines[0]);
        assert!(lines[0].contains("HKCU\\..\\Run"), "{}", lines[0]);
    }

    #[test]
    fn the_cap_counts_drops_instead_of_growing_forever() {
        let mut w = Watchdog::new();
        for i in 0..(MAX_EVENTS + 10) {
            w.observe_api(i as u64, "VirtualAlloc", "", "0x1");
        }
        assert_eq!(w.len(), MAX_EVENTS);
        assert_eq!(w.dropped(), 10);
        assert!(w.summary_line().contains("dropped"));
    }

    #[test]
    fn summary_line_counts_each_kind() {
        let mut w = Watchdog::new();
        w.observe_api(1, "CreateFileW", "a", "b");
        w.observe_api(2, "WriteFile", "a", "b");
        w.observe_api(3, "VirtualAlloc", "a", "b");
        let s = w.summary_line();
        assert!(s.contains("2 file"), "{s}");
        assert!(s.contains("1 memory"), "{s}");
    }
}
