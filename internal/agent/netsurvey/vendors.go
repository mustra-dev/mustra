package netsurvey

import "fmt"

// The makers a survey is most likely to meet, by the number each protocol's
// organisation gave them. These are selections with short names of our own,
// not copies of the registers; any other number is shown as one. A maker has
// several numbers when it was bought, split or registered twice.

// vendorName is the maker's name, or the number in the register's own style.
func vendorName(table map[int]string, id int, other string) string {
	if n := table[id]; n != "" {
		return n
	}
	return fmt.Sprintf(other, id)
}

// bacnetVendors: ASHRAE's register, https://bacnet.org/assigned-vendor-ids/
var bacnetVendors = map[int]string{
	2: "Trane", 3: "Daikin Applied", 5: "Johnson Controls", 6: "ABB", 7: "Siemens", 8: "Delta Controls", 9: "Siemens",
	10: "Schneider Electric", 11: "Schneider Electric (TAC)", 16: "Carrier", 17: "Honeywell", 18: "Alerton", 19: "Schneider Electric (TAC)",
	22: "Siemens", 23: "York", 24: "Automated Logic", 26: "Phoenix Controls", 28: "KMC Controls", 32: "Simplex", 34: "Notifier",
	35: "Reliable Controls", 36: "Tridium", 39: "Kieback & Peter", 42: "Acuity Brands", 52: "Badger Meter", 53: "Daikin",
	56: "Liebert", 73: "ABB", 77: "Carel", 79: "Hochiki", 80: "Sauter", 82: "Mitsubishi Electric", 83: "Mitsubishi Heavy Industries",
	86: "Watt Stopper", 89: "Saia-Burgess", 90: "Hitachi", 91: "Trend", 92: "Mitsubishi Electric", 98: "Toshiba", 99: "Mitsubishi Electric",
	105: "Priva", 111: "Leviton", 112: "Fujitsu", 113: "Vertiv", 127: "ABB", 129: "Carrier", 133: "Veris Industries", 140: "Viconics",
	141: "Yaskawa", 142: "DEOS", 144: "Fujitsu General", 148: "Temco Controls", 150: "Advantech", 160: "Rockwell Automation", 162: "ASI Controls",
	169: "Vacon", 171: "ABB (Cylon)", 173: "Mitsubishi Electric", 176: "Lutron", 178: "Loytec", 187: "Softing", 188: "Lynxspring",
	190: "Danfoss", 191: "Eaton", 196: "Yokogawa", 197: "Bosch", 199: "Innotech", 206: "Onicon", 222: "WAGO", 226: "Phoenix Contact",
	227: "Grundfos", 245: "Contemporary Controls", 246: "HMS Networks", 251: "Wilo", 260: "BACnet Stack (open source)", 264: "Regin",
	284: "Belimo", 294: "Legrand", 300: "Swegon", 302: "Hitachi", 306: "Badger Meter", 312: "Honeywell", 313: "Siemens", 329: "Trox",
	332: "Distech Controls", 333: "Honeywell", 335: "Schneider Electric", 351: "Setra", 364: "Distech Controls", 415: "Beckhoff",
	423: "Belimo", 432: "LG Electronics", 434: "Mitsubishi Electric", 435: "Delta Electronics", 486: "HMS Networks", 502: "EasyIO",
	544: "Midea", 546: "Kamstrup", 562: "Crestron", 607: "Dwyer", 744: "Bosch Thermotechnology", 767: "Viessmann", 801: "Signify",
	808: "ABB", 971: "Samsung", 985: "Ziehl-Abegg", 1059: "Stulz", 1096: "Moxa", 1141: "Johnson Controls-Hitachi", 1193: "Copeland",
	1210: "Bosch Rexroth", 1271: "Somfy", 1414: "Emerson", 1428: "Gree", 1467: "Systemair", 1494: "Haier", 1605: "Camfil", 1660: "ebm-papst",
}

// profinetVendors: the manufacturer IDs of PROFIBUS & PROFINET International,
// https://www.profibus.com/IM/Man_ID_Table.xml
var profinetVendors = map[int]string{
	2: "Rockwell Automation", 5: "ABB", 17: "Endress+Hauser", 18: "ABB", 22: "ABB", 23: "Honeywell", 26: "ABB", 42: "Siemens",
	55: "Yokogawa", 69: "Krohne", 93: "Pepperl+Fuchs", 96: "Baumer", 98: "Vega", 128: "Danfoss", 131: "SMC", 176: "Phoenix Contact",
	257: "SICK", 259: "Bosch Rexroth", 262: "Lenze", 263: "Siemens", 264: "Mitsubishi Electric", 265: "Eaton", 266: "SEW-Eurodrive",
	268: "HMS Networks", 271: "Parker Hannifin", 273: "Yaskawa", 279: "Softing", 285: "WAGO", 286: "Hilscher", 287: "Bosch Rexroth",
	288: "Beckhoff", 289: "Bihl+Wiedemann", 292: "Deutschmann", 294: "Leuze", 295: "HMS Networks", 297: "Schneider Electric", 298: "Baumer",
	299: "Turck", 303: "Murrelektronik", 304: "Hirschmann", 308: "Weidmüller", 309: "Euchner", 310: "ifm", 311: "Cognex", 317: "Turck",
	328: "Omron", 333: "Festo", 338: "Leuze", 342: "Contrinex", 347: "SensoPart", 350: "Baumer", 355: "Pepperl+Fuchs", 365: "Kunbus",
	372: "Phoenix Contact", 374: "HMS Networks", 383: "Cisco", 399: "Lapp", 403: "Harting", 408: "Kübler", 411: "KUKA", 412: "Datalogic",
	413: "Eaton", 415: "Yaskawa", 421: "Norgren", 433: "Emerson", 439: "Fanuc", 454: "Advantech", 467: "wenglor", 480: "Kunbus",
	509: "Keyence", 530: "Emerson", 531: "Yaskawa", 539: "Helmholz", 540: "Mitsubishi Electric", 545: "di-soric", 548: "Stäubli",
	553: "Moxa", 587: "Schmersal", 599: "Omron", 612: "Omron", 693: "Aventics", 774: "HMS Networks", 800: "Jumo", 839: "Jumo",
	843: "Zebra", 847: "Lapp", 865: "Universal Robots", 888: "Balluff", 944: "ABB Robotics", 1157: "Krohne", 1247: "Hirschmann",
	1361: "HMS Networks", 2351: "Pilz",
}

// enipVendors: ODVA publishes no register, so this is a short list of
// numbers that are widely documented by the makers and their users.
var enipVendors = map[int]string{
	1: "Rockwell Automation/Allen-Bradley", 5: "Rockwell Automation (Reliance)", 7: "SMC", 8: "Molex", 12: "Banner", 26: "Festo",
	40: "WAGO", 43: "Balluff", 44: "Yaskawa", 46: "ABB", 47: "Omron", 48: "Turck", 57: "Pepperl+Fuchs", 75: "ABB Robotics",
	77: "Rockwell Software", 82: "Mitsubishi Electric", 90: "HMS Networks", 97: "Danfoss", 108: "Beckhoff",
}
