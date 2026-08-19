package main

import (
	"bufio"
	"embed"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed static
var staticFS embed.FS

// ---------- Data models ----------

type ScanHost struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Vendor   string `json:"vendor"`
	Hostname string `json:"hostname"`
	State    string `json:"state"`
	Ports    []Port `json:"ports"`
}

type Port struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Service  string `json:"service"`
	Product  string `json:"product"`
	Version  string `json:"version"`
}

type ScanResult struct {
	Target   string     `json:"target"`
	Mode     string     `json:"mode"`
	Started  time.Time  `json:"started"`
	Finished time.Time  `json:"finished"`
	Duration float64    `json:"duration_s"`
	Running  bool       `json:"running"`
	Error    string     `json:"error,omitempty"`
	Hosts    []ScanHost `json:"hosts"`
}

type CaptureEvent struct {
	Time    float64 `json:"time"`
	Src     string  `json:"src"`
	Dst     string  `json:"dst"`
	Proto   string  `json:"proto"`
	DstPort int     `json:"dst_port"`
	Kind    string  `json:"kind"` // dns | http | tls | conn
	Host    string  `json:"host"`
	Detail  string  `json:"detail"`
}

type DomainCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
	Kind  string `json:"kind"`
}

type CaptureResult struct {
	Iface    string         `json:"iface"`
	Duration int            `json:"duration_s"`
	Started  time.Time      `json:"started"`
	Finished time.Time      `json:"finished"`
	Running  bool           `json:"running"`
	Error    string         `json:"error,omitempty"`
	Events   []CaptureEvent `json:"events"`
	Domains  []DomainCount  `json:"domains"`
}

type Neighbor struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Vendor string `json:"vendor"`
	State  string `json:"state"`
}

type Connection struct {
	Proto   string `json:"proto"`
	State   string `json:"state"`
	Local   string `json:"local"`
	Peer    string `json:"peer"`
	Process string `json:"process"`
}

type IfaceStat struct {
	Name    string `json:"name"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
	RxPkts  uint64 `json:"rx_pkts"`
	TxPkts  uint64 `json:"tx_pkts"`
}

type Status struct {
	Iface      string `json:"iface"`
	Subnet     string `json:"subnet"`
	NmapOK     bool   `json:"nmap_ok"`
	TsharkOK   bool   `json:"tshark_ok"`
	CanCapture bool   `json:"can_capture"`
	Version    string `json:"version"`
}

// ---------- App ----------

type App struct {
	mu         sync.Mutex
	iface      string
	subnet     string
	nmapPath   string
	nmapEnv    []string
	nmapExtra  []string
	macVendors map[string]string

	scan    *ScanResult
	capture *CaptureResult
}

func (a *App) vendor(mac string) string {
	if mac == "" {
		return ""
	}
	clean := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(mac, ":", ""), "-", ""))
	if len(clean) < 6 {
		return ""
	}
	if v, ok := a.macVendors[clean[:6]]; ok {
		return v
	}
	return ""
}

// ---------- nmap ----------

func (a *App) findNmap() {
	if p, err := exec.LookPath("nmap"); err == nil {
		a.nmapPath = p
		return
	}
	home, _ := os.UserHomeDir()
	w := filepath.Join(home, ".local", "bin", "nmap")
	if _, err := os.Stat(w); err == nil {
		a.nmapPath = w
		return
	}
	raw := filepath.Join(home, "tools", "nmap", "usr", "bin", "nmap")
	if _, err := os.Stat(raw); err == nil {
		a.nmapPath = raw
		lib := filepath.Join(home, "tools", "nmap", "usr", "lib", "x86_64-linux-gnu")
		datadir := filepath.Join(home, "tools", "nmap", "usr", "share", "nmap")
		a.nmapEnv = append(os.Environ(), "LD_LIBRARY_PATH="+lib)
		a.nmapExtra = []string{"--datadir", datadir}
	}
}

func (a *App) runScan(mode string) {
	a.mu.Lock()
	a.scan = &ScanResult{Target: a.subnet, Mode: mode, Started: time.Now(), Running: true}
	a.mu.Unlock()

	var args []string
	switch mode {
	case "quick":
		args = []string{"-sn"}
	case "ports":
		args = []string{"-sT", "--top-ports", "200"}
	default: // full
		args = []string{"-sT", "-sV", "--top-ports", "200", "--host-timeout", "60s"}
	}
	args = append(args, "-oX", "-")
	args = append(args, a.nmapExtra...)
	args = append(args, a.subnet)

	cmd := exec.Command(a.nmapPath, args...)
	cmd.Env = a.nmapEnv
	out, err := cmd.CombinedOutput()

	res := &ScanResult{Target: a.subnet, Mode: mode, Started: time.Now(), Running: false}
	if err != nil {
		res.Error = fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(out)))
	} else if hosts, perr := parseNmapXML(out); perr != nil {
		res.Error = perr.Error()
	} else {
		// nmap sin root no devuelve MAC/fabricante; lo fusionamos desde la tabla ARP
		neigh := a.neighbors()
		macByIP := map[string]Neighbor{}
		for _, n := range neigh {
			macByIP[n.IP] = n
		}
		for i := range hosts {
			if hosts[i].MAC == "" {
				if n, ok := macByIP[hosts[i].IP]; ok {
					hosts[i].MAC = n.MAC
					hosts[i].Vendor = n.Vendor
				}
			}
		}
		res.Hosts = hosts
	}
	res.Finished = time.Now()
	res.Duration = res.Finished.Sub(res.Started).Seconds()

	a.mu.Lock()
	a.scan = res
	a.mu.Unlock()
}

// ---------- nmap XML parsing ----------

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addresses []nmapAddr `xml:"address"`
	Hostnames struct {
		HN []nmapHN `xml:"hostname"`
	} `xml:"hostnames"`
	Ports struct {
		P []nmapPort `xml:"port"`
	} `xml:"ports"`
}

type nmapAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
	Vendor   string `xml:"vendor,attr"`
}

type nmapHN struct {
	Name string `xml:"name,attr"`
}

type nmapPort struct {
	PortID   int    `xml:"portid,attr"`
	Protocol string `xml:"protocol,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
	} `xml:"service"`
}

func parseNmapXML(data []byte) ([]ScanHost, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, err
	}
	hosts := make([]ScanHost, 0, len(run.Hosts))
	for _, h := range run.Hosts {
		sh := ScanHost{State: h.Status.State}
		for _, addr := range h.Addresses {
			switch addr.AddrType {
			case "ipv4":
				sh.IP = addr.Addr
			case "mac":
				sh.MAC = addr.Addr
				sh.Vendor = addr.Vendor
			}
		}
		if len(h.Hostnames.HN) > 0 {
			sh.Hostname = h.Hostnames.HN[0].Name
		}
		for _, p := range h.Ports.P {
			if p.State.State != "open" {
				continue
			}
			sh.Ports = append(sh.Ports, Port{
				Port:     p.PortID,
				Protocol: p.Protocol,
				State:    p.State.State,
				Service:  p.Service.Name,
				Product:  p.Service.Product,
				Version:  p.Service.Version,
			})
		}
		sort.Slice(sh.Ports, func(i, j int) bool { return sh.Ports[i].Port < sh.Ports[j].Port })
		hosts = append(hosts, sh)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].IP < hosts[j].IP })
	return hosts, nil
}

// ---------- tshark capture ----------

func (a *App) runCapture(iface string, duration int) {
	if iface == "" {
		iface = a.iface
	}
	a.mu.Lock()
	a.capture = &CaptureResult{Iface: iface, Duration: duration, Started: time.Now(), Running: true}
	a.mu.Unlock()

	fields := []string{
		"frame.time_epoch", "ip.src", "ip.dst", "_ws.col.Protocol",
		"tcp.dstport", "udp.dstport", "dns.qry.name", "http.host",
		"http.request.uri", "tls.handshake.extensions_server_name",
	}
	args := []string{"-i", iface, "-a", fmt.Sprintf("duration:%d", duration),
		"-T", "fields", "-E", "separator=\x1f", "-E", "occurrence=f", "-E", "header=n"}
	for _, f := range fields {
		args = append(args, "-e", f)
	}
	cmd := exec.Command("tshark", args...)
	out, err := cmd.CombinedOutput()

	res := &CaptureResult{Iface: iface, Duration: duration, Started: time.Now(), Running: false}
	res.Events = parseCapture(out)
	res.Domains = summarizeDomains(res.Events)
	if err != nil && len(res.Events) == 0 {
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" {
			res.Error = trimmed
		} else {
			res.Error = err.Error()
		}
	}
	res.Finished = time.Now()

	a.mu.Lock()
	a.capture = res
	a.mu.Unlock()
}

func parseCapture(out []byte) []CaptureEvent {
	events := []CaptureEvent{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\x1f")
		ev := CaptureEvent{}
		if len(parts) > 0 {
			ev.Time, _ = strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
		}
		if len(parts) > 1 {
			ev.Src = parts[1]
		}
		if len(parts) > 2 {
			ev.Dst = parts[2]
		}
		if len(parts) > 3 {
			ev.Proto = parts[3]
		}
		if len(parts) > 4 {
			ev.DstPort, _ = strconv.Atoi(parts[4])
		}
		if len(parts) > 5 && ev.DstPort == 0 {
			ev.DstPort, _ = strconv.Atoi(parts[5])
		}
		var dnsName, httpHost, httpURI, sni string
		if len(parts) > 6 {
			dnsName = parts[6]
		}
		if len(parts) > 7 {
			httpHost = parts[7]
		}
		if len(parts) > 8 {
			httpURI = parts[8]
		}
		if len(parts) > 9 {
			sni = parts[9]
		}
		switch {
		case dnsName != "":
			ev.Kind = "dns"
			ev.Host = dnsName
			ev.Detail = "consulta DNS"
		case httpHost != "":
			ev.Kind = "http"
			ev.Host = httpHost
			if httpURI != "" {
				ev.Detail = httpHost + httpURI
			} else {
				ev.Detail = httpHost
			}
		case sni != "":
			ev.Kind = "tls"
			ev.Host = sni
			ev.Detail = "TLS · " + sni
		default:
			ev.Kind = "conn"
			ev.Host = ev.Dst
			ev.Detail = fmt.Sprintf("%s:%d", ev.Dst, ev.DstPort)
		}
		// skip blank separator-only lines / meaningless packets
		if ev.Time == 0 && ev.Src == "" && ev.Dst == "" && ev.Proto == "" && ev.Host == "" {
			continue
		}
		events = append(events, ev)
	}
	return events
}

func summarizeDomains(events []CaptureEvent) []DomainCount {
	counts := map[string]*DomainCount{}
	order := []string{}
	for _, ev := range events {
		if ev.Kind != "dns" && ev.Kind != "tls" && ev.Kind != "http" {
			continue
		}
		if ev.Host == "" {
			continue
		}
		key := ev.Kind + "|" + ev.Host
		if _, ok := counts[key]; !ok {
			counts[key] = &DomainCount{Host: ev.Host, Kind: ev.Kind}
			order = append(order, key)
		}
		counts[key].Count++
	}
	out := []DomainCount{}
	for _, k := range order {
		out = append(out, *counts[k])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// ---------- ARP neighbors ----------

func (a *App) neighbors() []Neighbor {
	out, err := exec.Command("ip", "neigh", "show", "dev", a.iface).Output()
	if err != nil {
		return nil
	}
	res := []Neighbor{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 1 {
			continue
		}
		n := Neighbor{IP: f[0], State: f[len(f)-1]}
		for i := 0; i < len(f)-1; i++ {
			if f[i] == "lladdr" && i+1 < len(f) {
				n.MAC = f[i+1]
				n.Vendor = a.vendor(n.MAC)
			}
		}
		if n.State == "FAILED" {
			continue
		}
		res = append(res, n)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].IP < res[j].IP })
	return res
}

// ---------- connections (ss) ----------

func (a *App) connections() []Connection {
	out, err := exec.Command("ss", "-tunp").Output()
	if err != nil {
		return nil
	}
	res := []Connection{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 5 {
			continue
		}
		c := Connection{Proto: f[0], State: f[1], Local: f[4]}
		if len(f) > 5 {
			c.Peer = f[5]
		}
		if len(f) > 6 {
			proc := strings.Join(f[6:], " ")
			proc = strings.TrimPrefix(proc, "users:((")
			if i := strings.Index(proc, "\""); i >= 0 {
				rest := proc[i+1:]
				if j := strings.Index(rest, "\""); j >= 0 {
					c.Process = rest[:j]
				}
			} else {
				c.Process = proc
			}
		}
		res = append(res, c)
	}
	return res
}

// ---------- interface stats ----------

func (a *App) ifaceStats() []IfaceStat {
	out, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil
	}
	res := []IfaceStat{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		f := strings.Fields(line[i+1:])
		if len(f) < 16 {
			continue
		}
		rx, _ := strconv.ParseUint(f[0], 10, 64)
		rxp, _ := strconv.ParseUint(f[1], 10, 64)
		tx, _ := strconv.ParseUint(f[8], 10, 64)
		txp, _ := strconv.ParseUint(f[9], 10, 64)
		res = append(res, IfaceStat{Name: name, RxBytes: rx, TxBytes: tx, RxPkts: rxp, TxPkts: txp})
	}
	return res
}

// ---------- interface detection ----------

func detectIface(ifaceFlag string) (string, string) {
	candidates := []string{}
	if ifaceFlag != "" {
		candidates = append(candidates, ifaceFlag)
	}
	candidates = append(candidates, "wlp2s0", "wlan0", "wlp3s0")
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		candidates = append(candidates, iface.Name)
	}
	for _, name := range candidates {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			net := ipnet.IP.Mask(ipnet.Mask)
			ones, _ := ipnet.Mask.Size()
			subnet := fmt.Sprintf("%s/%d", net.To4().String(), ones)
			return name, subnet
		}
	}
	return "any", "192.168.3.0/24"
}

// ---------- HTTP handlers ----------

func (a *App) apiStatus(w http.ResponseWriter, r *http.Request) {
	s := Status{
		Iface:   a.iface,
		Subnet:  a.subnet,
		NmapOK:  a.nmapPath != "",
		Version: "nettop 1.0",
	}
	if _, err := exec.LookPath("tshark"); err == nil {
		s.TsharkOK = true
	}
	if out, err := exec.Command("/usr/sbin/getcap", "/usr/bin/dumpcap").Output(); err == nil {
		if strings.Contains(string(out), "cap_net_raw") {
			s.CanCapture = true
		}
	}
	writeJSON(w, s)
}

func (a *App) apiScanGet(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scan == nil {
		writeJSON(w, &ScanResult{Target: a.subnet, Running: false})
		return
	}
	writeJSON(w, a.scan)
}

func (a *App) apiScanStart(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "full"
	}
	a.mu.Lock()
	running := a.scan != nil && a.scan.Running
	a.mu.Unlock()
	if running {
		writeJSON(w, map[string]any{"error": "escaneo en curso"})
		return
	}
	go a.runScan(mode)
	writeJSON(w, map[string]any{"ok": true, "mode": mode})
}

func (a *App) apiCaptureGet(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.capture == nil {
		writeJSON(w, &CaptureResult{Running: false})
		return
	}
	writeJSON(w, a.capture)
}

func (a *App) apiCaptureStart(w http.ResponseWriter, r *http.Request) {
	dur := 15
	if d := r.URL.Query().Get("duration"); d != "" {
		if n, err := strconv.Atoi(d); err == nil && n > 0 && n <= 120 {
			dur = n
		}
	}
	iface := r.URL.Query().Get("iface")
	a.mu.Lock()
	running := a.capture != nil && a.capture.Running
	a.mu.Unlock()
	if running {
		writeJSON(w, map[string]any{"error": "captura en curso"})
		return
	}
	go a.runCapture(iface, dur)
	writeJSON(w, map[string]any{"ok": true, "duration": dur, "iface": iface})
}

func (a *App) apiNeighbors(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.neighbors())
}

func (a *App) apiConnections(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.connections())
}

func (a *App) apiStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, a.ifaceStats())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func main() {
	addr := flag.String("addr", ":8090", "listen address")
	ifaceFlag := flag.String("iface", "", "interface (auto-detect if empty)")
	subnetFlag := flag.String("subnet", "", "scan subnet (auto-detect if empty)")
	flag.Parse()

	a := &App{}
	a.macVendors = map[string]string{}
	a.findNmap()
	loadMacVendors(a)

	a.iface, a.subnet = detectIface(*ifaceFlag)
	if *subnetFlag != "" {
		a.subnet = *subnetFlag
	}

	mux := http.NewServeMux()

	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/status", a.apiStatus)
	mux.HandleFunc("/api/scan", a.apiScanGet)
	mux.HandleFunc("/api/scan/start", a.apiScanStart)
	mux.HandleFunc("/api/capture", a.apiCaptureGet)
	mux.HandleFunc("/api/capture/start", a.apiCaptureStart)
	mux.HandleFunc("/api/neighbors", a.apiNeighbors)
	mux.HandleFunc("/api/connections", a.apiConnections)
	mux.HandleFunc("/api/stats", a.apiStats)

	_, tsharkErr := exec.LookPath("tshark")
	log.Printf("nettop: escuchando en %s (iface=%s subnet=%s)", *addr, a.iface, a.subnet)
	log.Printf("nettop: nmap=%s tshark=%v", a.nmapPath, tsharkErr == nil)

	log.Fatal(http.ListenAndServe(*addr, mux))
}

func loadMacVendors(a *App) {
	home, _ := os.UserHomeDir()
	paths := []string{
		filepath.Join(home, "tools", "nmap", "usr", "share", "nmap", "nmap-mac-prefixes"),
		"/usr/share/nmap/nmap-mac-prefixes",
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				a.macVendors[strings.ToUpper(fields[0])] = strings.Join(fields[1:], " ")
			}
		}
		f.Close()
		if len(a.macVendors) > 0 {
			return
		}
	}
}
