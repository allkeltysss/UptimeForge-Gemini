package main

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/wh3r3ar3you/uptimeforge/internal/agent"
	"github.com/wh3r3ar3you/uptimeforge/internal/update"
	"github.com/wh3r3ar3you/uptimeforge/internal/version"
)

const (
	serviceName = "UptimeForgeAgent"
	// serviceAccount is the service's own virtual account: Windows makes it
	// with the service. No password, no administrator rights, and access to
	// nothing but the state dir.
	serviceAccount = `NT SERVICE\` + serviceName

	logName = "agent.log"
	maxLog  = 5 << 20
)

func service(args []string) int {
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = runService(args)
	case "install":
		var f flags
		if f, err = parseService(args); errors.Is(err, flag.ErrHelp) {
			return 0
		} else if err == nil {
			err = installService(f)
		}
	case "uninstall":
		err = uninstallService()
	default:
		fmt.Fprintln(os.Stderr, "usage: uptimeforge-agent service install --hub https://hub.example.com --token TOKEN | --join INVITE-CODE")
		fmt.Fprintln(os.Stderr, "       uptimeforge-agent service uninstall")
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// installDir is where the service lives. Program Files, not ProgramData:
// only administrators may create anything there, so nobody else can put a
// directory of their own in the agent's place beforehand.
func installDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", fmt.Errorf("no Program Files directory: %w", err)
	}
	return filepath.Join(base, "UptimeForge", "Agent"), nil
}

// installService copies this binary to Program Files and runs it as a
// service started at boot. Run again it replaces the binary and the
// settings; the saved token stays unless a new one is given.
func installService(f flags) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run as administrator")
	}
	if *f.hub == "" {
		return errors.New("--hub is required")
	}
	if err := agent.CheckHubURL(*f.hub, *f.insecure); err != nil {
		return err
	}
	dir, err := installDir()
	if err != nil {
		return err
	}
	stateDir := filepath.Join(dir, "state")
	if *f.token == "" && *f.join == "" && !hasSavedToken(stateDir) {
		return errors.New("--token or --join is required")
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err == nil {
		if err := stopService(s); err != nil {
			s.Close()
			return err
		}
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("open the service: %w", err)
	}

	exe := filepath.Join(dir, "uptimeforge-agent.exe")
	if err := copySelf(exe); err != nil {
		if s != nil {
			s.Start() // the old one goes on working
			s.Close()
		}
		return err
	}
	args := append([]string{"service", "run"}, f.serviceArgs(stateDir)...)
	cfg := mgr.Config{
		StartType: mgr.StartAutomatic, ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ErrorControl: mgr.ErrorNormal,
		ServiceStartName: serviceAccount, DisplayName: "UptimeForge agent",
		Description: "Runs the checks an UptimeForge hub assigns to this machine.",
	}
	if s == nil {
		s, err = m.CreateService(serviceName, exe, cfg, args...)
	} else {
		cfg.BinaryPathName = windows.ComposeCommandLine(append([]string{exe}, args...))
		err = s.UpdateConfig(cfg)
	}
	if err != nil {
		return fmt.Errorf("set up the service: %w", err)
	}
	defer s.Close()
	restart := func(d time.Duration) mgr.RecoveryAction {
		return mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: d}
	}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart(5 * time.Second), restart(30 * time.Second), restart(time.Minute)}, 3600); err != nil {
		return fmt.Errorf("set up the service's restarts: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil { // a launcher that gave up, too
		return fmt.Errorf("set up the service's restarts: %w", err)
	}

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if err := protect(stateDir); err != nil { // before the token goes there
		return fmt.Errorf("restrict access to %s: %w", stateDir, err)
	}
	if *f.token != "" {
		if err := agent.SaveToken(stateDir, *f.token); err != nil {
			return fmt.Errorf("save the token: %w", err)
		}
	}
	marker := filepath.Join(stateDir, update.ConnectedMarker("*"))
	old, _ := filepath.Glob(marker)
	for _, p := range old {
		os.Remove(p)
	}
	logPath := filepath.Join(stateDir, logName)
	var from int64
	if st, err := os.Stat(logPath); err == nil {
		from = st.Size()
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start the service: %w", err)
	}
	fmt.Printf("service %s is running, waiting for the hub...\n", serviceName)
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if got, _ := filepath.Glob(marker); len(got) > 0 {
			fmt.Printf("connected to the hub. Log: %s\n", logPath)
			return nil
		}
	}
	return fmt.Errorf("the service is installed, but it has not connected to the hub yet and keeps trying. Log %s:\n%s",
		logPath, logTail(logPath, from))
}

// copySelf puts this binary at dst, whose service is stopped.
func copySelf(dst string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if a, err := os.Stat(self); err == nil {
		if b, err := os.Stat(dst); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	src, err := os.Open(self)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // no-op after the rename
	_, err = io.Copy(out, src)
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	// The stopped process (or an antivirus) may hold the file a little longer.
	for i := 0; ; i++ {
		if err = os.Rename(tmp, dst); err == nil || i == 20 {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func stopService(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("query the service: %w", err)
	}
	if st.State == svc.Stopped {
		return nil
	}
	// An error here is a service that is stopping already or has just
	// stopped; one that does neither is caught below.
	_, stopErr := s.Control(svc.Stop)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if st, err = s.Query(); err != nil {
			return fmt.Errorf("query the service: %w", err)
		}
		if st.State == svc.Stopped {
			return nil
		}
	}
	return errors.Join(errors.New("the service does not stop"), stopErr)
}

func uninstallService() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run as administrator")
	}
	dir, err := installDir()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open the service: %w", err)
	}
	defer s.Close()
	if err := stopService(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete the service: %w", err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "state")); err != nil {
		return fmt.Errorf("the service is removed, but not its files: %w", err)
	}
	fmt.Println("service", serviceName, "and its saved token are removed")
	if err := os.RemoveAll(dir); err != nil { // Windows keeps a running program
		fmt.Println("delete the program itself by hand:", dir)
	}
	return nil
}

// protect leaves dir (the token, the installed updates and the log) to
// SYSTEM, administrators and the service; what it holds inherits that.
func protect(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(
		"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;" + serviceSID(serviceName) + ")") // 0x1301bf: modify
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// serviceSID is the SID of NT SERVICE\name, as `sc showsid` prints it:
// S-1-5-80 and the SHA-1 of the upper-case UTF-16 name.
func serviceSID(name string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(strings.ToUpper(name))) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	sum := sha1.Sum(b)
	sid := "S-1-5-80"
	for i := 0; i < len(sum); i += 4 {
		sid += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(sum[i:]))
	}
	return sid
}

// logTail is the end of what the log gained since it was from bytes long.
func logTail(path string, from int64) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "(no log yet)"
	}
	if from <= int64(len(b)) {
		b = b[from:]
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.Join(lines[max(0, len(lines)-10):], "\n")
}

// runService is the service itself: the launcher, logging to the state dir.
func runService(args []string) error {
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return errors.New("service run is started by the Windows service manager; use launch by hand")
	}
	stateDir, err := parseLaunch(args)
	if err != nil {
		return err
	}
	out, err := openLog(filepath.Join(stateDir, logName), maxLog)
	if err != nil {
		return err
	}
	defer out.Close()
	log := slog.New(slog.NewTextHandler(out, nil))
	slog.SetDefault(log)
	if err := dieTogether(); err != nil {
		log.Warn("a killed launcher would leave the agent running", "err", err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	log.Info("UptimeForge agent service", "version", version.Version, "state_dir", stateDir)
	return svc.Run(serviceName, handler(func(ctx context.Context) error {
		err := update.LaunchTo(ctx, stateDir, self, args, out)
		if err != nil {
			log.Error("launcher stopped", "err", err)
		}
		return err
	}))
}

// handler runs a function as a service until it returns or Windows stops it.
type handler func(ctx context.Context) error

func (run handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case err := <-done:
			if err != nil && ctx.Err() == nil {
				return true, 1 // the recovery actions restart it
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 15000}
				cancel()
			}
		}
	}
}

// dieTogether puts this process, and so every child it starts, into a job
// that ends with it: a killed launcher leaves no agent behind (on Linux
// Pdeathsig does this). The handle stays open for the life of the process.
func dieTogether() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return err
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		windows.CloseHandle(job)
		return err
	}
	return nil
}
