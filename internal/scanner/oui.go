package scanner

import (
	"bufio"
	"io"
	"os"
	"strings"
	"sync"
)

// ouiByVendor is a deliberately small list of MAC prefixes for devices that
// are common at home. Every entry was checked against a public copy of the
// IEEE registry. A missing vendor is fine; a wrong one would mislead somebody
// trying to identify an unknown device.
var ouiByVendor = map[string]string{
	"Amazon":           "44:65:0d f0:27:2d 74:c2:46 fc:65:de 68:37:e9 84:d6:d0 40:b4:cd 0c:47:c9",
	"Apple":            "00:03:93 00:0a:27 00:0a:95 00:17:f2 00:1b:63 00:1c:b3 00:1e:c2 00:25:00 3c:07:54 a4:5e:60 f0:18:98 ac:bc:32 28:cf:e9 7c:d1:c3",
	"Arduino":          "a8:61:0a",
	"ASUS":             "00:0c:6e 04:d9:f5",
	"AVM":              "00:04:0e",
	"Axis":             "00:40:8c ac:cc:8e",
	"Belkin":           "ec:1a:59 b4:75:0e 94:10:3e",
	"Brother":          "00:80:77 00:1b:a9",
	"Canon":            "00:00:85 00:1e:8f",
	"Cisco":            "00:00:0c",
	"Cisco-Linksys":    "00:14:bf 00:18:39 00:1a:70 00:1d:7e 00:21:29 00:25:9c",
	"Dahua":            "3c:ef:8c 90:02:a9",
	"Dell":             "00:14:22",
	"Epson":            "00:00:48 00:26:ab",
	"Espressif":        "24:0a:c4 30:ae:a4 24:6f:28 a4:cf:12 5c:cf:7f 18:fe:34 84:f3:eb ec:fa:bc 60:01:94 2c:3a:e8 b4:e6:2d cc:50:e3 3c:71:bf 7c:9e:bd",
	"Google":           "3c:5a:b4 f4:f5:d8 54:60:09 f4:f5:e8 94:eb:2c 00:1a:11",
	"Hewlett Packard":  "00:01:e6 00:17:a4 3c:d9:2b",
	"Hikvision":        "44:19:b6 c0:56:e3 bc:ad:28",
	"Intel":            "00:1b:21 00:02:b3 00:15:17",
	"Microsoft":        "00:15:5d 00:22:48 7c:1e:52",
	"MikroTik":         "4c:5e:0c d4:ca:6d 6c:3b:6b 64:d1:54 e4:8d:8c",
	"Nest":             "18:b4:30 64:16:66",
	"Netgear":          "00:09:5b 00:14:6c 00:1b:2f 00:1f:33 20:4e:7f a0:40:a0 9c:3d:cf",
	"Nintendo":         "00:09:bf 00:17:ab 00:1f:32",
	"Parallels":        "00:1c:42",
	"PC Engines":       "00:0d:b9",
	"Philips Lighting": "00:17:88 ec:b5:fa",
	"QNAP":             "24:5e:be",
	"Raspberry Pi":     "b8:27:eb dc:a6:32 e4:5f:01 d8:3a:dd 28:cd:c1 2c:cf:67",
	"Realtek":          "00:e0:4c",
	"Roku":             "b0:a7:37 b8:3e:59 dc:3a:5e 00:0d:4b ac:3a:7a cc:6d:a0 d8:31:34",
	"Samsung":          "00:00:f0 00:12:fb",
	"Sonos":            "00:0e:58 5c:aa:fd 94:9f:3e b8:e9:37 78:28:ca 34:7e:5c 48:a6:b8",
	"Sony":             "00:04:1f 00:13:a9 00:d9:d1 00:1d:ba",
	"Supermicro":       "00:25:90 0c:c4:7a",
	"Synology":         "00:11:32",
	"TP-Link":          "50:c7:bf 14:cc:20 98:da:c4 ec:08:6b c0:4a:00 f4:f2:6d 60:e3:27",
	"Ubiquiti":         "00:15:6d 00:27:22 04:18:d6 24:a4:3c 44:d9:e7 68:72:51 80:2a:a8 b4:fb:e4 dc:9f:db f0:9f:c2 fc:ec:da 78:8a:20 74:83:c2 e0:63:da 18:e8:29",
	"VirtualBox":       "08:00:27",
	"VMware":           "00:0c:29 00:50:56 00:05:69 00:1c:14",
	"Xen":              "00:16:3e",
}

var vendorByOUI = func() map[string]string {
	m := make(map[string]string)
	for vendor, prefixes := range ouiByVendor {
		for _, p := range strings.Fields(prefixes) {
			m[p] = vendor
		}
	}
	return m
}()

// vendorFor expects a normalized MAC. Randomized MACs never match because
// registered prefixes do not have the locally administered bit set.
func vendorFor(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	if v := vendorByOUI[mac[:8]]; v != "" {
		return v
	}
	digits := strings.ReplaceAll(mac, ":", "")
	installed := installedVendors()
	for _, n := range []int{9, 7, 6} { // the most specific assignment first
		if len(digits) >= n && installed[digits[:n]] != "" {
			return installed[digits[:n]]
		}
	}
	return ""
}

// installedVendors reads the full list that comes with Nmap, if Nmap is
// installed. Its licence does not allow shipping a copy here.
var installedVendors = sync.OnceValue(func() map[string]string {
	for _, dir := range []string{"/opt/homebrew", "/usr/local", "/usr"} {
		f, err := os.Open(dir + "/share/nmap/nmap-mac-prefixes")
		if err != nil {
			continue
		}
		defer f.Close()
		return parseVendorFile(f)
	}
	return nil
})

// parseVendorFile reads lines such as "B827EB Raspberry Pi Foundation".
func parseVendorFile(r io.Reader) map[string]string {
	vendors := make(map[string]string)
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		prefix, vendor, ok := strings.Cut(lines.Text(), " ")
		if ok && !strings.HasPrefix(prefix, "#") {
			vendors[strings.ToLower(prefix)] = sanitize(vendor, 60)
		}
	}
	return vendors
}
