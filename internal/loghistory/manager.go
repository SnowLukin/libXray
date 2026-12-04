package loghistory

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"sync"

	"github.com/xtls/libxray/logmask"

	applog "github.com/xtls/xray-core/app/log"
	commonlog "github.com/xtls/xray-core/common/log"
)

type Manager struct {
	mu             sync.Mutex
	config         *Config
	consoleFactory func() closableHandler
	// A prepared VPN config must not reopen a plain file after collection is revoked.
	markerPath string
	handler    *Handler
	failure    *State
	// One mask outlives handlers and key changes: servers of the started
	// config stay visible.
	mask *logmask.Mask
}

type closableHandler interface {
	commonlog.Handler
	Close() error
}

type teeHandler struct {
	console closableHandler
	history *Handler
}

func (h *teeHandler) Handle(message commonlog.Message) {
	h.console.Handle(message)
	if h.history != nil {
		h.history.Handle(message)
	}
}

func (h *teeHandler) Close() error {
	err := error(nil)
	if h.history != nil {
		err = h.history.Close()
	}
	if consoleErr := h.console.Close(); err == nil {
		err = consoleErr
	}
	return err
}

func (m *Manager) Register() error {
	return applog.RegisterHandlerCreator(applog.LogType_File, m.create)
}

func (m *Manager) Configure(config *Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if config == nil {
		m.config = nil
		if m.handler != nil {
			_ = m.handler.Close()
		}
		return nil
	}
	copy := *config
	if copy.Policy == (Policy{}) {
		copy.Policy = DefaultPolicy()
	}
	if err := copy.Policy.Validate(); err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(copy.MaskKey)
	if !filepath.IsAbs(copy.Directory) || len(copy.ConnectionID) > 128 || err != nil {
		return errors.New("invalid_log_history_config")
	}
	// The mask applies live to the running handler, so its fields do not make
	// the history a different one.
	if m.config == nil || !sameHistory(*m.config, copy) {
		if m.handler != nil && !m.handler.finished() {
			return errors.New("log_history_busy")
		}
	}
	m.currentMask().SetKey(key)
	m.mask.SetAPIOrigins(copy.APIOrigins)
	if m.config != nil && sameHistory(*m.config, copy) {
		m.config = &copy
		return nil
	}
	m.config = &copy
	m.markerPath = filepath.Join(copy.Directory, "xray-core.log")

	m.handler = nil
	m.failure = nil
	return nil
}

func sameHistory(a, b Config) bool {
	return a.Directory == b.Directory && a.ConnectionID == b.ConnectionID && a.Policy == b.Policy
}

// RememberServers keeps our servers from the Xray config visible in the
// history: connections in Xray lines go to them.
func (m *Manager) RememberServers(xrayJSON string) {
	m.mu.Lock()
	mask := m.currentMask()
	m.mu.Unlock()
	mask.RememberServers(xrayJSON)
}

// currentMask returns the mask, creating a keyless one before the first
// configuration: the history never gets raw text. Callers hold m.mu.
func (m *Manager) currentMask() *logmask.Mask {
	if m.mask == nil {
		m.mask = logmask.New(nil)
	}

	return m.mask
}

func (m *Manager) State() *State {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handler != nil {
		state := m.handler.State()
		return &state
	}
	if m.failure != nil {
		state := *m.failure
		return &state
	}
	return nil
}

func (m *Manager) create(_ applog.LogType, options applog.HandlerCreatorOptions) (commonlog.Handler, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if filepath.Clean(options.Path) != m.markerPath {
		creator, err := commonlog.CreateFileLogWriter(options.Path)
		if err != nil {
			return nil, err
		}
		return commonlog.NewLogger(creator), nil
	}
	console := m.newConsoleHandler()
	if m.config == nil {
		return &teeHandler{console: console}, nil
	}

	if m.handler != nil && !m.handler.finished() {
		return &teeHandler{console: console}, nil
	}
	writer, err := New(*m.config)
	if err != nil {
		m.failure = &State{Version: 1, Status: "failed", ConnectionID: connectionID(m.config.ConnectionID), ErrorCode: SafeErrorCode(err)}
		return &teeHandler{console: console}, nil
	}
	m.handler = newHandler(*m.config, writer, m.currentMask())
	return &teeHandler{console: console, history: m.handler}, nil
}

func (m *Manager) newConsoleHandler() closableHandler {
	if m.consoleFactory != nil {
		return m.consoleFactory()
	}
	return commonlog.NewLogger(commonlog.CreateStdoutLogWriter()).(closableHandler)
}
