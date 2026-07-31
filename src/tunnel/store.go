package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	log "github.com/schollz/logger"
)

type PersistedTunnel struct {
	TunnelID    string     `json:"tunnel_id"`
	Subdomain   string     `json:"subdomain"`
	Type        TunnelType `json:"type"`
	LocalAddr   string     `json:"local_addr"`
	Password    string     `json:"password,omitempty"`
	Token       string     `json:"token,omitempty"`
	AccessToken string     `json:"access_token,omitempty"`
	Private     bool       `json:"private"`
	PublicPort  int        `json:"public_port,omitempty"`
	RemoteAddr  string     `json:"remote_addr"`
	CreatedAt   time.Time  `json:"created_at"`
}

type TunnelStore struct {
	mu        sync.RWMutex
	filePath  string
	tunnels   map[string]*PersistedTunnel
	dirty     bool
	encKey    []byte
	aeadCache map[string]cipher.AEAD // cached AEAD objects per key hash
}

func NewTunnelStore(filePath string, password string) *TunnelStore {
	s := &TunnelStore{
		filePath:  filePath,
		tunnels:   make(map[string]*PersistedTunnel),
		aeadCache: make(map[string]cipher.AEAD),
	}
	if password != "" {
		h := sha256.Sum256([]byte(password))
		s.encKey = h[:]
	}
	s.load()
	return s
}

func (s *TunnelStore) Save(t *PersistedTunnel) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tunnels[t.TunnelID] = t
	s.dirty = true
	return s.flush()
}

func (s *TunnelStore) Delete(tunnelID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tunnels, tunnelID)
	s.dirty = true
	return s.flush()
}

func (s *TunnelStore) LoadAll() []*PersistedTunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*PersistedTunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		result = append(result, t)
	}
	return result
}

func (s *TunnelStore) Lookup(tunnelID string) *PersistedTunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunnels[tunnelID]
}

func (s *TunnelStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirty {
		return s.flushLocked()
	}
	return nil
}

func (s *TunnelStore) load() {
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		log.Warnf("tunnel store: read %s: %v", s.filePath, err)
		return
	}
	if s.encKey != nil {
		data, err = s.decrypt(data)
		if err != nil {
			log.Warnf("tunnel store: decrypt %s: %v", s.filePath, err)
			return
		}
	}
	var tunnels []*PersistedTunnel
	if err := json.Unmarshal(data, &tunnels); err != nil {
		log.Warnf("tunnel store: decode %s: %v", s.filePath, err)
		return
	}
	for _, t := range tunnels {
		s.tunnels[t.TunnelID] = t
	}
	log.Infof("tunnel store: loaded %d persisted tunnels from %s", len(tunnels), s.filePath)
}

func (s *TunnelStore) flush() error {
	return s.flushLocked()
}

func (s *TunnelStore) flushLocked() error {
	if !s.dirty {
		return nil
	}
	dir := filepath.Dir(s.filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tunnels := make([]*PersistedTunnel, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		tunnels = append(tunnels, t)
	}
	data, err := json.Marshal(tunnels)
	if err != nil {
		return err
	}
	if s.encKey != nil {
		data, err = s.encrypt(data)
		if err != nil {
			return err
		}
	}
	tmpPath := s.filePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, s.filePath); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

func encryptAESGCM(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	return aead.Seal(nonce, nonce, plain, nil), nil
}

func decryptAESGCM(ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonceSize := aead.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return aead.Open(nil, nonce, ciphertext, nil)
}

// getAEAD returns a cached AES-GCM AEAD cipher for encKey, creating it once.
// No mutex needed — TunnelStore methods are called sequentially (single relay goroutine).
func (s *TunnelStore) getAEAD() (cipher.AEAD, error) {
	cacheKey := hex.EncodeToString(s.encKey)
	if aead, ok := s.aeadCache[cacheKey]; ok {
		return aead, nil
	}
	block, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	s.aeadCache[cacheKey] = aead
	return aead, nil
}

func (s *TunnelStore) encrypt(plain []byte) ([]byte, error) {
	aead, err := s.getAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	return aead.Seal(nonce, nonce, plain, nil), nil
}

func (s *TunnelStore) decrypt(ciphertext []byte) ([]byte, error) {
	aead, err := s.getAEAD()
	if err != nil {
		return nil, err
	}
	nonceSize := aead.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return aead.Open(nil, nonce, ciphertext, nil)
}
