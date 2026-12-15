package main

import (
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gofrs/uuid/v5"
	_ "modernc.org/sqlite"
)

const (
	nodeTypeVLESS  = "vless"
	nodeTypeSOCKS5 = "socks5"
	socksAuthNone  = "none"
	socksAuthPass  = "password"
)

// Only these open fields may be returned by the API.
type fields struct {
	Type         string `json:"type,omitempty"`
	Name         string `json:"name"`
	ListenPort   uint16 `json:"listen_port"`
	RelayEnabled bool   `json:"relay_enabled"`
	Server       string `json:"server"`
	ServerPort   uint16 `json:"server_port"`
	SocksAuth    string `json:"socks_auth,omitempty"`
	ServerName   string `json:"server_name,omitempty"`
	Fingerprint  string `json:"fingerprint,omitempty"`
	Flow         string `json:"flow,omitempty"`
}

// Secrets are kept only in memory, credentials JSON is used only for storage.
type credentials struct {
	UUID          string `json:"uuid,omitempty"`
	PublicKey     string `json:"public_key,omitempty"`
	ShortID       string `json:"short_id,omitempty"`
	SocksUsername string `json:"socks_username,omitempty"`
	SocksPassword string `json:"socks_password,omitempty"`
}

func nodeType(n node) string {
	if n.Type == "" {
		return nodeTypeVLESS
	}
	return n.Type
}

type node struct {
	ID            string `json:"id"`
	ConfigVersion uint64 `json:"config_version,omitempty"`
	fields
	credentials
}

func nodeConfigVersion(n node) uint64 {
	if n.ConfigVersion == 0 {
		return 1
	}
	return n.ConfigVersion
}

type balancer struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ListenPort uint16 `json:"listen_port"`
	Policy     string `json:"policy"`
}

const (
	maxBalancers        = 32
	policyFastest       = "fastest"
	policyStickyFastest = "sticky-fastest"
)

func validBalancerPolicy(policy string) bool {
	return policy == policyFastest || policy == policyStickyFastest
}

func findNode(nodes []node, id string) node {
	for _, n := range nodes {
		if n.ID == id {
			return n
		}
	}
	return node{}
}

var hostname = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validSocksCredential(value string) bool {
	return len(value) >= 1 && len(value) <= 255 && utf8.ValidString(value)
}

func parseNodeServer(n node) (netip.Addr, error) {
	ip, err := netip.ParseAddr(n.Server)
	if err != nil || ip.Zone() != "" || n.ServerPort == 0 {
		return netip.Addr{}, errors.New("укажите IP-адрес и порт сервера")
	}
	// Check the normalized address too: ::ffff:0.0.0.0 is an IPv4-mapped
	// unspecified address and some dialers would route it to loopback.
	ip = ip.Unmap()
	if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, errors.New("укажите IP-адрес и порт сервера")
	}
	return ip, nil
}

func validate(nodes []node) error {
	if len(nodes) > 32 {
		return errors.New("допустимо не более 32 узлов")
	}
	ids, names, ports := map[string]bool{}, map[string]bool{}, map[uint16]bool{}
	for _, n := range nodes {
		if n.ID == "" || ids[n.ID] || strings.Contains(n.ID, "/") {
			return errors.New("некорректный ID узла")
		}
		if strings.TrimSpace(n.Name) == "" || len(n.Name) > 128 || strings.IndexFunc(n.Name, unicode.IsControl) >= 0 || names[strings.ToLower(n.Name)] {
			return errors.New("укажите уникальное имя узла до 128 байт")
		}
		if n.ListenPort < 1024 || ports[n.ListenPort] {
			return errors.New("нужен уникальный SOCKS-порт от 1024 до 65535")
		}
		ids[n.ID], names[strings.ToLower(n.Name)], ports[n.ListenPort] = true, true, true
		if _, err := parseNodeServer(n); err != nil {
			return err
		}
		switch nodeType(n) {
		case nodeTypeVLESS:
			if n.SocksAuth != "" || n.SocksUsername != "" || n.SocksPassword != "" {
				return errors.New("поля SOCKS5 недопустимы для VLESS")
			}
			if len(n.ServerName) > 253 || !hostname.MatchString(n.ServerName) {
				return errors.New("некорректное имя сервера SNI")
			}
			if n.Flow != "" && n.Flow != "xtls-rprx-vision" {
				return errors.New("поддерживается только xtls-rprx-vision или пустой flow")
			}
			if n.Fingerprint == "" {
				return errors.New("укажите fingerprint uTLS")
			}
			if id, err := uuid.FromString(n.UUID); err != nil || id == uuid.Nil {
				return errors.New("неверный UUID VLESS")
			}
			if key, err := base64.RawURLEncoding.DecodeString(n.PublicKey); err != nil || len(key) != 32 {
				return errors.New("публичный ключ Reality: нужны 32 байта в base64url без дополнения")
			}
			if _, err := hex.DecodeString(n.ShortID); err != nil || len(n.ShortID) > 16 {
				return errors.New("short_id: от 0 до 8 байт в hex")
			}
		case nodeTypeSOCKS5:
			if n.ServerName != "" || n.Fingerprint != "" || n.Flow != "" || n.UUID != "" || n.PublicKey != "" || n.ShortID != "" {
				return errors.New("поля VLESS недопустимы для SOCKS5")
			}
			switch n.SocksAuth {
			case socksAuthNone:
				if n.SocksUsername != "" || n.SocksPassword != "" {
					return errors.New("логин и пароль недопустимы без авторизации SOCKS5")
				}
			case socksAuthPass:
				if !validSocksCredential(n.SocksUsername) || !validSocksCredential(n.SocksPassword) {
					return errors.New("логин и пароль SOCKS5: от 1 до 255 байт UTF-8")
				}
			default:
				return errors.New("укажите socks_auth: none или password")
			}
		default:
			return errors.New("неизвестный тип узла")
		}
	}
	return nil
}

// validateProxyEndpoints rejects a SOCKS5 proxy address that points at any
// Relay input in the proposed configuration. This guards against recursion
// through Relay's own SOCKS ports or balancers.
func validateProxyEndpoints(nodes []node, balancers []balancer, listenHost string) error {
	host, err := netip.ParseAddr(listenHost)
	if err != nil {
		return errors.New("некорректный адрес прослушивания Relay")
	}
	inputs := make(map[netip.AddrPort]bool, len(nodes)+len(balancers))
	for _, n := range nodes {
		inputs[netip.AddrPortFrom(host.Unmap(), n.ListenPort)] = true
	}
	for _, b := range balancers {
		inputs[netip.AddrPortFrom(host.Unmap(), b.ListenPort)] = true
	}
	for _, n := range nodes {
		if nodeType(n) != nodeTypeSOCKS5 {
			continue
		}
		ip, err := parseNodeServer(n)
		if err != nil {
			return err
		}
		if inputs[netip.AddrPortFrom(ip, n.ServerPort)] {
			return fmt.Errorf("адрес SOCKS5-прокси узла %q совпадает с входом Relay", n.Name)
		}
	}
	return nil
}

func validateBalancers(balancers []balancer) error {
	if len(balancers) > maxBalancers {
		return errors.New("допустимо не более 32 балансировщиков")
	}
	ids, names, ports := map[string]bool{}, map[string]bool{}, map[uint16]bool{}
	for _, b := range balancers {
		if b.ID == "" || ids[b.ID] || strings.Contains(b.ID, "/") {
			return errors.New("некорректный ID балансировщика")
		}
		if b.Name == "" || strings.TrimSpace(b.Name) != b.Name || len(b.Name) > 128 || strings.IndexFunc(b.Name, unicode.IsControl) >= 0 || names[strings.ToLower(b.Name)] {
			return errors.New("укажите уникальное имя балансировщика до 128 байт")
		}
		if b.ListenPort < 1024 || ports[b.ListenPort] {
			return errors.New("нужен уникальный SOCKS-порт балансировщика от 1024 до 65535")
		}
		if !validBalancerPolicy(b.Policy) {
			return errors.New("неизвестная политика балансировщика")
		}
		ids[b.ID], names[strings.ToLower(b.Name)], ports[b.ListenPort] = true, true, true
	}
	return nil
}

func validateConfig(nodes []node, balancers []balancer) error {
	if err := validate(nodes); err != nil {
		return err
	}
	if err := validateBalancers(balancers); err != nil {
		return err
	}
	nodeByPort := make(map[uint16]node, len(nodes))
	for _, n := range nodes {
		nodeByPort[n.ListenPort] = n
	}
	for _, b := range balancers {
		if n, ok := nodeByPort[b.ListenPort]; ok {
			return fmt.Errorf("порт SOCKS %d уже используется узлом %q", b.ListenPort, n.Name)
		}
	}
	return nil
}

// SQLite contains credentials. Create the file with restrictive permissions
// before the driver opens it, irrespective of the user's umask.
func openDB(filename string) (*sql.DB, error) {
	name, err := filepath.Abs(filename)
	if err != nil || strings.ContainsAny(name, "?#") {
		return nil, errors.New("некорректный путь к БД")
	}
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", name)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS nodes (id TEXT PRIMARY KEY, config TEXT NOT NULL)`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err = db.Exec(`CREATE TABLE IF NOT EXISTS balancers (id TEXT PRIMARY KEY, config TEXT NOT NULL)`); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func loadNodes(db *sql.DB) ([]node, error) {
	rows, err := db.Query(`SELECT id, config FROM nodes ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []node
	for rows.Next() {
		var id string
		var raw []byte
		if err = rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var n node
		if json.Unmarshal(raw, &n) != nil || n.ID != id {
			return nil, fmt.Errorf("повреждена запись узла №%d", len(nodes)+1)
		}
		if n.Type == "" {
			n.Type = nodeTypeVLESS
		}
		n.ConfigVersion = nodeConfigVersion(n)
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

type vlessNodeRecord struct {
	ID            string `json:"id"`
	ConfigVersion uint64 `json:"config_version"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	ListenPort    uint16 `json:"listen_port"`
	RelayEnabled  bool   `json:"relay_enabled"`
	Server        string `json:"server"`
	ServerPort    uint16 `json:"server_port"`
	ServerName    string `json:"server_name"`
	Fingerprint   string `json:"fingerprint"`
	Flow          string `json:"flow"`
	UUID          string `json:"uuid"`
	PublicKey     string `json:"public_key"`
	ShortID       string `json:"short_id"`
}

type socksNodeRecord struct {
	ID            string `json:"id"`
	ConfigVersion uint64 `json:"config_version"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	ListenPort    uint16 `json:"listen_port"`
	RelayEnabled  bool   `json:"relay_enabled"`
	Server        string `json:"server"`
	ServerPort    uint16 `json:"server_port"`
	SocksAuth     string `json:"socks_auth"`
	SocksUsername string `json:"socks_username,omitempty"`
	SocksPassword string `json:"socks_password,omitempty"`
}

func marshalNode(n node) ([]byte, error) {
	if nodeType(n) == nodeTypeSOCKS5 {
		return json.Marshal(socksNodeRecord{
			ID: n.ID, ConfigVersion: nodeConfigVersion(n), Type: nodeTypeSOCKS5, Name: n.Name, ListenPort: n.ListenPort,
			RelayEnabled: n.RelayEnabled, Server: n.Server, ServerPort: n.ServerPort,
			SocksAuth: n.SocksAuth, SocksUsername: n.SocksUsername, SocksPassword: n.SocksPassword,
		})
	}
	return json.Marshal(vlessNodeRecord{
		ID: n.ID, ConfigVersion: nodeConfigVersion(n), Type: nodeTypeVLESS, Name: n.Name, ListenPort: n.ListenPort,
		RelayEnabled: n.RelayEnabled, Server: n.Server, ServerPort: n.ServerPort,
		ServerName: n.ServerName, Fingerprint: n.Fingerprint, Flow: n.Flow,
		UUID: n.UUID, PublicKey: n.PublicKey, ShortID: n.ShortID,
	})
}

func saveNode(db *sql.DB, n node, remove bool) error {
	if remove {
		_, err := db.Exec(`DELETE FROM nodes WHERE id = ?`, n.ID)
		return err
	}
	data, err := marshalNode(n)
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO nodes(id,config) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET config=excluded.config`, n.ID, string(data))
	return err
}

func loadBalancers(db *sql.DB) ([]balancer, error) {
	rows, err := db.Query(`SELECT id, config FROM balancers ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var balancers []balancer
	for rows.Next() {
		var id string
		var raw []byte
		if err = rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var b balancer
		if json.Unmarshal(raw, &b) != nil || b.ID != id {
			return nil, fmt.Errorf("повреждена запись балансировщика №%d", len(balancers)+1)
		}
		balancers = append(balancers, b)
	}
	return balancers, rows.Err()
}

func saveBalancer(db *sql.DB, b balancer, remove bool) error {
	if remove {
		_, err := db.Exec(`DELETE FROM balancers WHERE id = ?`, b.ID)
		return err
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO balancers(id,config) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET config=excluded.config`, b.ID, string(data))
	return err
}
