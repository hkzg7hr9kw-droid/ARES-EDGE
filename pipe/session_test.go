package pipe

import (
	"crypto/tls"
	"errors"
	"math"
	"sync"
	"testing"
	"time"
)

func TestCertProviderFailsClosedWhenUnset(t *testing.T) {
	p := &CertProvider{}
	if _, err := p.GetCertificate(nil); !errors.Is(err, ErrNoCertificateLoaded) {
		t.Fatalf("GetCertificate: got %v, want ErrNoCertificateLoaded", err)
	}
	if _, err := p.GetClientCertificate(nil); !errors.Is(err, ErrNoCertificateLoaded) {
		t.Fatalf("GetClientCertificate: got %v, want ErrNoCertificateLoaded", err)
	}
}

func TestCertProviderLoadAndReload(t *testing.T) {
	caPEM, caKey := generateTestCA(t)
	certA, keyA := generateTestCert(t, caPEM, caKey, "ares-node-a", false)
	certB, keyB := generateTestCert(t, caPEM, caKey, "ares-node-b", false)

	p, err := NewCertProvider(certA, keyA)
	if err != nil {
		t.Fatalf("NewCertProvider: %v", err)
	}
	first, err := p.GetClientCertificate(nil)
	if err != nil {
		t.Fatalf("GetClientCertificate: %v", err)
	}
	if _, err := p.GetCertificate(nil); err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if err := p.Reload(certB, keyB); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	second, err := p.GetClientCertificate(nil)
	if err != nil {
		t.Fatalf("GetClientCertificate after reload: %v", err)
	}
	if first.Leaf.Equal(second.Leaf) {
		t.Fatal("reload did not rotate the certificate")
	}
	if err := p.Reload(certA, []byte("not a key")); err == nil {
		t.Fatal("Reload with invalid key must fail")
	}
}

func TestNewMTLSConfig(t *testing.T) {
	caPEM, caKey := generateTestCA(t)
	certPEM, keyPEM := generateTestCert(t, caPEM, caKey, "ares-node", false)
	provider, err := NewCertProvider(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("NewCertProvider: %v", err)
	}
	if _, err := NewMTLSConfig(true, []byte("bad"), provider); err == nil {
		t.Fatal("NewMTLSConfig with invalid CA must fail")
	}
	if _, err := NewMTLSConfig(true, caPEM, nil); err == nil {
		t.Fatal("NewMTLSConfig without certificate provider must fail closed")
	}
	srv, err := NewMTLSConfig(true, caPEM, provider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(server): %v", err)
	}
	if srv.MinVersion != tls.VersionTLS13 || srv.MaxVersion != tls.VersionTLS13 {
		t.Fatal("mTLS config must be TLS 1.3 only")
	}
	if srv.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("server config must require and verify client certificates")
	}
	cli, err := NewMTLSConfig(false, caPEM, provider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(client): %v", err)
	}
	if cli.MinVersion != tls.VersionTLS13 {
		t.Fatal("client config must be TLS 1.3 only")
	}
	if cli.ClientAuth != tls.NoClientCert {
		t.Fatal("client config must not require a client certificate at the listener level")
	}
}

func TestFullJitterDelayBounds(t *testing.T) {
	for _, tc := range []struct {
		base    time.Duration
		attempt uint64
		max     time.Duration
	}{
		{base: time.Second, attempt: 0, max: time.Second},
		{base: time.Second, attempt: 1, max: 2 * time.Second},
		{base: time.Second, attempt: 6, max: time.Minute},
		{base: time.Second, attempt: 30, max: time.Minute},
		{base: time.Second, attempt: math.MaxUint64, max: time.Minute},
		{base: time.Minute, attempt: 1, max: time.Minute},
	} {
		for i := 0; i < 64; i++ {
			d, err := FullJitterDelay(tc.base, tc.attempt)
			if err != nil {
				t.Fatalf("FullJitterDelay(%v, %d): %v", tc.base, tc.attempt, err)
			}
			if d < 0 || d > tc.max {
				t.Fatalf("FullJitterDelay(%v, %d) = %v, want [0, %v]", tc.base, tc.attempt, d, tc.max)
			}
		}
	}
	if d, err := FullJitterDelay(0, 3); err != nil || d != 0 {
		t.Fatalf("FullJitterDelay(0, 3) = %v, %v", d, err)
	}
	if _, err := FullJitterDelay(-time.Second, 0); err == nil {
		t.Fatal("negative base must fail")
	}
}

func TestStreamGateAdmitsMonotonicFrames(t *testing.T) {
	g := NewStreamGate(7)
	for seq := uint64(1); seq <= 5; seq++ {
		if err := g.Accept(7, seq); err != nil {
			t.Fatalf("Accept(7, %d): %v", seq, err)
		}
	}
	if err := g.Accept(7, 3); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed seq: got %v, want ErrReplay", err)
	}
	if err := g.Accept(7, 0); !errors.Is(err, ErrReplay) {
		t.Fatalf("zero seq: got %v, want ErrReplay", err)
	}
	if err := g.Accept(6, 100); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("stale epoch: got %v, want ErrEpochMismatch", err)
	}
	if err := g.Accept(8, 100); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("future epoch: got %v, want ErrEpochMismatch", err)
	}
}

func TestStreamGateSequenceExhaustion(t *testing.T) {
	g := NewStreamGate(1)
	if err := g.Accept(1, math.MaxUint64); err != nil {
		t.Fatalf("Accept max seq: %v", err)
	}
	if err := g.Accept(1, math.MaxUint64); !errors.Is(err, ErrSequenceExhaustion) {
		t.Fatalf("got %v, want ErrSequenceExhaustion", err)
	}
	if err := g.Accept(1, 2); !errors.Is(err, ErrSequenceExhaustion) {
		t.Fatalf("accepting after exhaustion: got %v, want ErrSequenceExhaustion", err)
	}
}

func TestStreamGateAdvanceEpochResetsSequenceSpace(t *testing.T) {
	g := NewStreamGate(1)
	if err := g.Accept(1, 10); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if err := g.advanceEpoch(1); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("equal epoch: got %v, want ErrEpochRegression", err)
	}
	if err := g.advanceEpoch(0); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("lower epoch: got %v, want ErrEpochRegression", err)
	}
	if err := g.advanceEpoch(2); err != nil {
		t.Fatalf("advanceEpoch(2): %v", err)
	}
	if g.ActiveEpoch() != 2 {
		t.Fatalf("ActiveEpoch = %d, want 2", g.ActiveEpoch())
	}
	if err := g.Accept(2, 1); err != nil {
		t.Fatalf("sequence space must reset after epoch advance: %v", err)
	}
	if err := g.Accept(1, 11); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("old epoch must be dropped: %v", err)
	}
}

func TestSessionGateIndependentSequenceSpaces(t *testing.T) {
	s := NewSessionGate(3)
	if s.Epoch() != 3 {
		t.Fatalf("Epoch = %d, want 3", s.Epoch())
	}
	if err := s.AcceptControl(3, 1); err != nil {
		t.Fatalf("AcceptControl(3, 1): %v", err)
	}
	if err := s.AcceptData(3, 1); err != nil {
		t.Fatalf("data space must be independent of control space: %v", err)
	}
	if err := s.AcceptControl(3, 2); err != nil {
		t.Fatalf("AcceptControl(3, 2): %v", err)
	}
	if err := s.AcceptData(3, 2); err != nil {
		t.Fatalf("AcceptData(3, 2): %v", err)
	}
}

func TestSessionGateAdvanceEpochCoversBothPlanes(t *testing.T) {
	s := NewSessionGate(1)
	if err := s.AcceptControl(1, 5); err != nil {
		t.Fatalf("AcceptControl: %v", err)
	}
	if err := s.AcceptData(1, 6); err != nil {
		t.Fatalf("AcceptData: %v", err)
	}
	if err := s.AdvanceEpoch(2); err != nil {
		t.Fatalf("AdvanceEpoch(2): %v", err)
	}
	if err := s.AcceptControl(2, 1); err != nil {
		t.Fatalf("control gate must be advanced: %v", err)
	}
	if err := s.AcceptData(2, 1); err != nil {
		t.Fatalf("data gate must be advanced: %v", err)
	}
	if err := s.AdvanceEpoch(2); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("equal epoch: got %v, want ErrEpochRegression", err)
	}
}

func TestSessionGateConcurrentAdmission(t *testing.T) {
	s := NewSessionGate(1)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seq := uint64(1); seq <= 200; seq++ {
				_ = s.AcceptControl(1, seq)
			}
		}()
	}
	wg.Wait()
}

func TestClientSessionSequenceAllocationFailsClosed(t *testing.T) {
	s := NewClientSession(4)
	epoch, seq, err := s.NextControlFrame()
	if err != nil || epoch != 4 || seq != 1 {
		t.Fatalf("NextControlFrame = %d, %d, %v", epoch, seq, err)
	}
	epoch, seq, err = s.NextDataFrame()
	if err != nil || epoch != 4 || seq != 1 {
		t.Fatalf("NextDataFrame = %d, %d, %v", epoch, seq, err)
	}
	s.controlSeq = math.MaxUint64
	s.dataSeq = math.MaxUint64
	if _, _, err := s.NextControlFrame(); !errors.Is(err, ErrSequenceExhaustion) {
		t.Fatalf("control: got %v, want ErrSequenceExhaustion", err)
	}
	if _, _, err := s.NextDataFrame(); !errors.Is(err, ErrSequenceExhaustion) {
		t.Fatalf("data: got %v, want ErrSequenceExhaustion", err)
	}
}

func TestClientSessionCommitEpochResetsSequences(t *testing.T) {
	s := NewClientSession(1)
	if _, seq, err := s.NextControlFrame(); err != nil || seq != 1 {
		t.Fatalf("NextControlFrame = %v, %v", seq, err)
	}
	if _, seq, err := s.NextDataFrame(); err != nil || seq != 1 {
		t.Fatalf("NextDataFrame = %v, %v", seq, err)
	}
	if _, seq, _ := s.NextControlFrame(); seq != 2 {
		t.Fatalf("control sequence must advance within an epoch, got %d", seq)
	}

	if err := s.CommitEpoch(2); err != nil {
		t.Fatalf("CommitEpoch(2): %v", err)
	}
	epoch, seq, err := s.NextControlFrame()
	if err != nil || epoch != 2 || seq != 1 {
		t.Fatalf("control sequence must reset to 1 on commit: got epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	epoch, seq, err = s.NextDataFrame()
	if err != nil || epoch != 2 || seq != 1 {
		t.Fatalf("data sequence must reset to 1 on commit: got epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	if err := s.CommitEpoch(2); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("equal epoch commit: got %v, want ErrEpochRegression", err)
	}
}

func TestClientSessionResyncEpoch(t *testing.T) {
	s := NewClientSession(4)
	if _, seq, err := s.NextControlFrame(); err != nil || seq != 1 {
		t.Fatalf("NextControlFrame = %v, %v", seq, err)
	}
	if _, seq, _ := s.NextDataFrame(); seq != 1 {
		t.Fatalf("data sequence must be allocatable, got %d", seq)
	}

	if err := s.ResyncEpoch(7); err != nil {
		t.Fatalf("ResyncEpoch(7): %v", err)
	}
	epoch, seq, err := s.NextControlFrame()
	if err != nil || epoch != 7 || seq != 1 {
		t.Fatalf("sequence space must reset on resync: got epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	if s.ProposeEpoch() != 8 {
		t.Fatalf("ProposeEpoch after resync = %d, want 8", s.ProposeEpoch())
	}
	if err := s.ResyncEpoch(6); !errors.Is(err, ErrEpochRegression) {
		t.Fatalf("resync below committed epoch: got %v, want ErrEpochRegression", err)
	}
	if err := s.ResyncEpoch(7); err != nil {
		t.Fatalf("resync to the committed epoch must be a no-op, got %v", err)
	}
}

func TestSessionGateAdmissionAtomicWithEpochAdvance(t *testing.T) {
	s := NewSessionGate(1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for seq := uint64(1); ; seq++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := s.AcceptControl(1, seq); err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for seq := uint64(1); ; seq++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := s.AcceptData(1, seq); err != nil {
				return
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	if err := s.AdvanceEpoch(2); err != nil {
		t.Fatalf("AdvanceEpoch(2): %v", err)
	}
	close(stop)
	wg.Wait()

	if err := s.AcceptControl(1, 1<<20); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("control plane on old epoch after advance: got %v, want ErrEpochMismatch", err)
	}
	if err := s.AcceptData(1, 1<<20); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("data plane on old epoch after advance: got %v, want ErrEpochMismatch", err)
	}
	if err := s.AcceptControl(2, 1); err != nil {
		t.Fatalf("control gate must be on the new epoch: %v", err)
	}
	if err := s.AcceptData(2, 1); err != nil {
		t.Fatalf("data gate must be on the new epoch: %v", err)
	}
}

func TestStreamGateAcceptDuringEpochAdvance(t *testing.T) {
	g := NewStreamGate(1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for seq := uint64(1); ; seq++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := g.Accept(1, seq); err != nil {
				return
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	if err := g.advanceEpoch(2); err != nil {
		t.Fatalf("advanceEpoch: %v", err)
	}
	close(stop)
	wg.Wait()
	if g.ActiveEpoch() != 2 {
		t.Fatalf("ActiveEpoch = %d, want 2", g.ActiveEpoch())
	}
	if err := g.Accept(2, 1); err != nil {
		t.Fatalf("new epoch sequence space must start clean after advance: %v", err)
	}
	if err := g.Accept(1, 1); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("old-epoch frame: got %v, want ErrEpochMismatch", err)
	}
}
