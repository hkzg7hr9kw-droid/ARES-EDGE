// Command ares-anchor pushes and verifies signed checkpoints of evidence
// and kill-audit chain tips to a WORM anchor sink. Anchoring is strictly
// out-of-band: it never runs inline with dispatch and never blocks an
// EmergencyKill. -push anchors the live chain tip and writes a signed
// checkpoint bundle (no-clobber) only if the sink accepts the anchor AND
// returns a receipt that verifies; -verify re-checks the bundle offline
// against the live chain and the sink. Every refusal — sink immutability or
// version refusal, corrupt or truncated chain, receipt mismatch, rollback,
// fork, bad flags, bad keys — exits non-zero. There is no local-only
// fallback: if the sink refuses, the push fails.
//
// The anchor signer key is a dedicated Ed25519 keypair (generate with
// ares-acc keygen) and must never be reused for planner, HITL approval, or
// kill signing.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"ares/anchor"
	"ares/evidence"
	edgev1 "ares/proto/ares/edge/v1"
)

const (
	exitOK   = 0
	exitFail = 1
)

// killAuditGenesis mirrors the v0.7.0 kill-audit.log genesis previous-entry
// hash (cmd/ares-kill killAuditGenesis).
const killAuditGenesis = "0000000000000000000000000000000000000000000000000000000000000000"

// newObjectLockClient is the injection seam for the S3 Object Lock
// transport. The default builds a transport-hardened HTTPS client (TLS 1.3
// only, no proxy, no redirects, SSRF guards, SigV4) and fails closed unless
// an explicit -s3-endpoint (or ARES_ANCHOR_S3_ENDPOINT), a region, and
// credentials (ARES_ANCHOR_S3_ACCESS_KEY_ID / ARES_ANCHOR_S3_SECRET_ACCESS_KEY)
// are all present. Tests override this variable with a fake and restore
// defaultObjectLockClient.
var newObjectLockClient = defaultObjectLockClient

func defaultObjectLockClient(cfg *anchorConfig) (anchor.ObjectLockClient, error) {
	endpoint := cfg.s3Endpoint
	if strings.TrimSpace(endpoint) == "" {
		endpoint = os.Getenv(s3EndpointEnv)
	}
	region := cfg.s3Region
	if strings.TrimSpace(region) == "" {
		region = os.Getenv(s3RegionEnv)
	}
	accessKeyID := os.Getenv(s3KeyEnv)
	secretAccessKey := os.Getenv(s3SecretEnv)
	return newHardenedS3ObjectLockClient(s3AdapterConfig{
		Endpoint:        endpoint,
		Region:          region,
		Bucket:          cfg.sinkBucket,
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secretAccessKey,
	})
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type anchorConfig struct {
	push       bool
	verify     bool
	chainType  string
	chainFile  string
	chainID    string
	exportSha  string
	sink       string
	sinkRoot   string
	sinkBucket string
	sinkPrefix string
	s3Endpoint string
	s3Region   string
	retention  time.Duration
	keyFile    string
	keyID      string
	pubkeyFile string
	out        string
	bundle     string
}

func parseArgs(args []string, stderr io.Writer) (*anchorConfig, error) {
	cfg := &anchorConfig{}
	fs := flag.NewFlagSet("ares-anchor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&cfg.push, "push", false, "anchor the chain tip and write a signed checkpoint bundle (required unless -verify)")
	fs.BoolVar(&cfg.verify, "verify", false, "verify a pushed bundle against the live chain and sink (required unless -push)")
	fs.StringVar(&cfg.chainType, "chain-type", "", "chain type: evidence or kill (required)")
	fs.StringVar(&cfg.chainFile, "chain-file", "", "path to the chain log: evidence.log or kill-audit.log (required)")
	fs.StringVar(&cfg.chainID, "chain-id", "", "stable chain identity recorded in the checkpoint (required)")
	fs.StringVar(&cfg.exportSha, "export-sha256", "", "SHA-256 hex of the exported bundle the checkpoint vouches for (required, 64 hex)")
	fs.StringVar(&cfg.sink, "sink", "", "anchor sink: file or s3worm (required)")
	fs.StringVar(&cfg.sinkRoot, "sink-root", "", "file sink root directory (required for -sink file)")
	fs.StringVar(&cfg.sinkBucket, "sink-bucket", "", "WORM bucket name (required for -sink s3worm)")
	fs.StringVar(&cfg.sinkPrefix, "sink-prefix", "", "object key prefix inside the WORM bucket (optional for -sink s3worm)")
	fs.StringVar(&cfg.s3Endpoint, "s3-endpoint", "", "pinned HTTPS S3 endpoint origin for -sink s3worm (e.g. https://s3.us-east-1.amazonaws.com; falls back to ARES_ANCHOR_S3_ENDPOINT)")
	fs.StringVar(&cfg.s3Region, "s3-region", "", "S3 region for -sink s3worm SigV4 signing (falls back to ARES_ANCHOR_S3_REGION)")
	fs.DurationVar(&cfg.retention, "retention", 0, "Object Lock COMPLIANCE retention for -sink s3worm pushes (must be > 0)")
	fs.StringVar(&cfg.keyFile, "key-file", "", "anchor signer Ed25519 private key, PKCS#8 PEM (required for -push; never reuse kill/planner keys)")
	fs.StringVar(&cfg.keyID, "key-id", "", "anchor signer key ID (required for -push)")
	fs.StringVar(&cfg.pubkeyFile, "pubkey-file", "", "pinned anchor signer public key, PKIX PEM or raw 32 bytes (required for -verify)")
	fs.StringVar(&cfg.out, "out", "", "bundle output path, no-clobber (required for -push)")
	fs.StringVar(&cfg.bundle, "bundle", "", "bundle input path written by -push (required for -verify)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if cfg.push == cfg.verify {
		return nil, errors.New("exactly one of -push or -verify is required")
	}
	switch cfg.chainType {
	case "evidence", "kill":
	default:
		return nil, fmt.Errorf("-chain-type must be evidence or kill, got %q", cfg.chainType)
	}
	switch cfg.sink {
	case "file", "s3worm":
	default:
		return nil, fmt.Errorf("-sink must be file or s3worm, got %q", cfg.sink)
	}
	if !isSha256Hex(cfg.exportSha) {
		return nil, errors.New("-export-sha256 must be 64 lowercase hex characters")
	}
	if cfg.sink == "file" && strings.TrimSpace(cfg.sinkRoot) == "" {
		return nil, errors.New("-sink-root is required for -sink file")
	}
	if cfg.sink == "s3worm" {
		if strings.TrimSpace(cfg.sinkBucket) == "" {
			return nil, errors.New("-sink-bucket is required for -sink s3worm")
		}
		if cfg.push && cfg.retention <= 0 {
			return nil, errors.New("-retention must be > 0 for -sink s3worm pushes")
		}
	}
	for flagName, value := range map[string]string{
		"chain-file": cfg.chainFile,
		"chain-id":   cfg.chainID,
	} {
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("-%s is required", flagName)
		}
	}
	if cfg.push {
		for flagName, value := range map[string]string{
			"key-file": cfg.keyFile,
			"key-id":   cfg.keyID,
			"out":      cfg.out,
		} {
			if strings.TrimSpace(value) == "" {
				return nil, fmt.Errorf("-%s is required for -push", flagName)
			}
		}
	}
	if cfg.verify {
		for flagName, value := range map[string]string{
			"pubkey-file": cfg.pubkeyFile,
			"bundle":      cfg.bundle,
		} {
			if strings.TrimSpace(value) == "" {
				return nil, fmt.Errorf("-%s is required for -verify", flagName)
			}
		}
	}
	return cfg, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ares-anchor: %v\n", err)
		return exitFail
	}
	if cfg.push {
		if err := runPush(cfg, stdout); err != nil {
			fmt.Fprintf(stderr, "ares-anchor: %v\n", err)
			return exitFail
		}
		return exitOK
	}
	if err := runVerify(cfg, stdout); err != nil {
		fmt.Fprintf(stderr, "ares-anchor: %v\n", err)
		return exitFail
	}
	return exitOK
}

// chainSnapshot is the read-only view of a chain log: its verified tip,
// height, exact bytes (the anchored payload), and, for kill audits, the
// parsed entries.
type chainSnapshot struct {
	headHash    string
	height      int
	bytes       []byte
	killEntries []killAuditEntry
}

// checkpointBundle is the file written by -push and consumed by -verify.
type checkpointBundle struct {
	SignedCheckpoint *anchor.SignedCheckpoint `json:"signed_checkpoint"`
	Receipt          *anchor.Receipt          `json:"receipt"`
}

func readChain(cfg *anchorConfig) (*chainSnapshot, error) {
	if cfg.chainType == "evidence" {
		return readEvidenceChain(cfg.chainFile)
	}
	return readKillChain(cfg.chainFile)
}

// readEvidenceChain loads the evidence log via the frozen package's
// exported reader and fail-closes unless every record's hash and link
// re-verify from genesis.
func readEvidenceChain(chainFile string) (*chainSnapshot, error) {
	records, err := evidence.LoadRecords(chainFile)
	if err != nil {
		return nil, fmt.Errorf("load evidence chain: %w", err)
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("evidence chain %s is empty", chainFile)
	}
	previous := evidence.GenesisPreviousRecordHash
	for i, rec := range records {
		if rec == nil {
			return nil, fmt.Errorf("evidence chain record %d is nil", i)
		}
		if subtle.ConstantTimeCompare([]byte(rec.GetPreviousRecordHash()), []byte(previous)) != 1 {
			return nil, fmt.Errorf("evidence chain record %d does not link to its predecessor", i)
		}
		hash, err := evidence.HashRecord(rec)
		if err != nil {
			return nil, fmt.Errorf("evidence chain record %d hash: %w", i, err)
		}
		if subtle.ConstantTimeCompare([]byte(rec.GetRecordHash()), []byte(hash)) != 1 {
			return nil, fmt.Errorf("evidence chain record %d record_hash does not match recomputed hash", i)
		}
		previous = rec.GetRecordHash()
	}
	blob, err := os.ReadFile(chainFile)
	if err != nil {
		return nil, fmt.Errorf("read evidence chain: %w", err)
	}
	return &chainSnapshot{
		headHash: records[len(records)-1].GetRecordHash(),
		height:   len(records),
		bytes:    blob,
	}, nil
}

// killAuditEntry mirrors the v0.7.0 kill-audit.log record shape
// (cmd/ares-kill killAuditEntry) read-only.
type killAuditEntry struct {
	RecordID          string `json:"record_id"`
	RecordedAtUnix    int64  `json:"recorded_at_unix"`
	ScopeID           string `json:"scope_id"`
	Content           string `json:"content"`
	ContentSha256     string `json:"content_sha256"`
	PreviousEntryHash string `json:"previous_entry_hash"`
	EntryHash         string `json:"entry_hash"`
}

// killAuditHashInput mirrors the v0.7.0 kill-audit entry-hash preimage.
type killAuditHashInput struct {
	RecordID          string `json:"record_id"`
	RecordedAtUnix    int64  `json:"recorded_at_unix"`
	ScopeID           string `json:"scope_id"`
	Content           string `json:"content"`
	ContentSha256     string `json:"content_sha256"`
	PreviousEntryHash string `json:"previous_entry_hash"`
}

func killAuditEntryHash(in killAuditHashInput) (string, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// readKillChain parses and fully re-verifies a v0.7.0 kill-audit.log:
// content digests, entry hashes, and the genesis-anchored chain link.
func readKillChain(chainFile string) (*chainSnapshot, error) {
	f, err := os.Open(chainFile)
	if err != nil {
		return nil, fmt.Errorf("open kill audit log: %w", err)
	}
	defer f.Close()
	var entries []killAuditEntry
	previous := killAuditGenesis
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if sc.Text() == "" {
			continue
		}
		var entry killAuditEntry
		if err := json.Unmarshal(sc.Bytes(), &entry); err != nil {
			return nil, fmt.Errorf("kill audit log entry %d: decode: %w", lineNo, err)
		}
		if entry.RecordID == "" || entry.ScopeID == "" || entry.Content == "" || entry.EntryHash == "" {
			return nil, fmt.Errorf("kill audit log entry %d: required fields missing", lineNo)
		}
		if entry.RecordedAtUnix <= 0 {
			return nil, fmt.Errorf("kill audit log entry %d: recorded_at_unix must be positive", lineNo)
		}
		sum := sha256.Sum256([]byte(entry.Content))
		if entry.ContentSha256 != hex.EncodeToString(sum[:]) {
			return nil, fmt.Errorf("kill audit log entry %d: content_sha256 mismatch", lineNo)
		}
		if entry.PreviousEntryHash != previous {
			return nil, fmt.Errorf("kill audit log entry %d: previous_entry_hash mismatch", lineNo)
		}
		hash, err := killAuditEntryHash(killAuditHashInput{
			RecordID:          entry.RecordID,
			RecordedAtUnix:    entry.RecordedAtUnix,
			ScopeID:           entry.ScopeID,
			Content:           entry.Content,
			ContentSha256:     entry.ContentSha256,
			PreviousEntryHash: entry.PreviousEntryHash,
		})
		if err != nil {
			return nil, fmt.Errorf("kill audit log entry %d: recompute entry hash: %w", lineNo, err)
		}
		if hash != entry.EntryHash {
			return nil, fmt.Errorf("kill audit log entry %d: entry_hash mismatch", lineNo)
		}
		previous = entry.EntryHash
		entries = append(entries, entry)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read kill audit log: %w", err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("kill audit log %s is empty", chainFile)
	}
	blob, err := os.ReadFile(chainFile)
	if err != nil {
		return nil, fmt.Errorf("read kill audit log: %w", err)
	}
	return &chainSnapshot{
		headHash:    entries[len(entries)-1].EntryHash,
		height:      len(entries),
		bytes:       blob,
		killEntries: entries,
	}, nil
}

// evidenceChainReader adapts frozen-package evidence records to the
// exported anchor.ChainReader interface, read-only.
type evidenceChainReader struct {
	id      string
	records []*edgev1.EvidenceRecord
}

func (r *evidenceChainReader) ChainID() string                   { return r.id }
func (r *evidenceChainReader) Records() []*edgev1.EvidenceRecord { return r.records }

func buildSink(cfg *anchorConfig) (anchor.InclusionVerifier, error) {
	switch cfg.sink {
	case "file":
		return anchor.NewFileSink(cfg.sinkRoot)
	case "s3worm":
		client, err := newObjectLockClient(cfg)
		if err != nil {
			return nil, err
		}
		return anchor.NewS3WormSink(client, cfg.sinkBucket, cfg.sinkPrefix)
	default:
		return nil, fmt.Errorf("unknown sink %q", cfg.sink)
	}
}

func runPush(cfg *anchorConfig, stdout io.Writer) error {
	priv, err := loadEd25519PrivateKey(cfg.keyFile)
	if err != nil {
		return fmt.Errorf("-key-file: %w", err)
	}
	snapshot, err := readChain(cfg)
	if err != nil {
		return err
	}
	sink, err := buildSink(cfg)
	if err != nil {
		return fmt.Errorf("-sink: %w", err)
	}
	cp := &anchor.Checkpoint{
		ChainID:        cfg.chainID,
		Height:         uint64(snapshot.height),
		HeadRecordHash: snapshot.headHash,
		ExportSha256:   cfg.exportSha,
		TimestampUnix:  time.Now().UTC().Unix(),
	}
	sc, err := anchor.SignCheckpoint(priv, cfg.keyID, cp)
	if err != nil {
		return fmt.Errorf("sign checkpoint: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var receipt *anchor.Receipt
	switch s := sink.(type) {
	case *anchor.FileSink:
		receipt, err = s.Put(ctx, sc, snapshot.bytes)
	case *anchor.S3WormSink:
		receipt, err = s.Put(ctx, sc, cfg.retention)
	default:
		err = fmt.Errorf("unknown sink implementation %T", sink)
	}
	if err != nil {
		return fmt.Errorf("sink refused anchor (fail-closed, no local-only fallback): %w", err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); err != nil {
		return fmt.Errorf("sink returned an unverifiable receipt (fail-closed): %w", err)
	}
	bundle := &checkpointBundle{SignedCheckpoint: sc, Receipt: receipt}
	data, err := json.Marshal(bundle)
	if err != nil {
		return fmt.Errorf("marshal checkpoint bundle: %w", err)
	}
	f, err := os.OpenFile(cfg.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("-out %s already exists (no-clobber)", cfg.out)
		}
		return fmt.Errorf("write bundle: %w", err)
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		_ = os.Remove(cfg.out)
		return fmt.Errorf("write bundle: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(cfg.out)
		return fmt.Errorf("sync bundle: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(cfg.out)
		return fmt.Errorf("close bundle: %w", err)
	}
	fmt.Fprintf(stdout, "ares-anchor: pushed chain=%s type=%s height=%d head=%s sink=%s receipt=%s bundle=%s\n",
		cfg.chainID, cfg.chainType, snapshot.height, snapshot.headHash, cfg.sink, receipt.ReceiptURI, cfg.out)
	return nil
}

func runVerify(cfg *anchorConfig, stdout io.Writer) error {
	pub, err := loadEd25519PublicKey(cfg.pubkeyFile)
	if err != nil {
		return fmt.Errorf("-pubkey-file: %w", err)
	}
	bundleBytes, err := os.ReadFile(cfg.bundle)
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}
	var bundle checkpointBundle
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		return fmt.Errorf("decode bundle: %w", err)
	}
	if bundle.SignedCheckpoint == nil || bundle.Receipt == nil {
		return errors.New("bundle must contain both signed_checkpoint and receipt")
	}
	sink, err := buildSink(cfg)
	if err != nil {
		return fmt.Errorf("-sink: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	switch cfg.chainType {
	case "evidence":
		records, err := evidence.LoadRecords(cfg.chainFile)
		if err != nil {
			return fmt.Errorf("load evidence chain: %w", err)
		}
		opts := anchor.VerifyOptions{
			ChainID:      cfg.chainID,
			ExportSha256: cfg.exportSha,
			Inclusion:    sink,
		}
		if err := anchor.VerifyAgainstChain(ctx, bundle.SignedCheckpoint, pub, &evidenceChainReader{id: cfg.chainID, records: records}, bundle.Receipt, opts); err != nil {
			return fmt.Errorf("checkpoint verification failed (fail-closed): %w", err)
		}
	case "kill":
		if err := verifyKillBundle(ctx, cfg, bundle.SignedCheckpoint, bundle.Receipt, pub, sink); err != nil {
			return fmt.Errorf("checkpoint verification failed (fail-closed): %w", err)
		}
	default:
		return fmt.Errorf("unknown chain type %q", cfg.chainType)
	}
	fmt.Fprintf(stdout, "ares-anchor: verified chain=%s type=%s sink=%s receipt=%s\n",
		cfg.chainID, cfg.chainType, cfg.sink, bundle.Receipt.ReceiptURI)
	return nil
}

// verifyKillBundle verifies a kill-audit checkpoint offline: signature,
// full kill-audit integrity, rollback/fork at the checkpointed height,
// export digest, and sink inclusion. The kill audit uses its own hash
// scheme, so the frozen anchor.VerifyAgainstChain link re-verification
// (protobuf-canonical evidence hashes) cannot be reused; every check it
// would perform is performed here against the kill-audit scheme instead.
func verifyKillBundle(ctx context.Context, cfg *anchorConfig, sc *anchor.SignedCheckpoint, receipt *anchor.Receipt, pub ed25519.PublicKey, sink anchor.InclusionVerifier) error {
	if err := anchor.VerifyCheckpoint(sc, pub); err != nil {
		return fmt.Errorf("checkpoint signature: %w", err)
	}
	snapshot, err := readKillChain(cfg.chainFile)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(sc.Checkpoint.ChainID), []byte(cfg.chainID)) != 1 {
		return fmt.Errorf("%w: checkpoint claims chain %q, want %q", anchor.ErrChainIDMismatch, sc.Checkpoint.ChainID, cfg.chainID)
	}
	if sc.Checkpoint.Height > uint64(snapshot.height) {
		return fmt.Errorf("%w: checkpoint height %d exceeds live kill audit height %d", anchor.ErrRollbackDetected, sc.Checkpoint.Height, snapshot.height)
	}
	head := snapshot.killEntries[sc.Checkpoint.Height-1].EntryHash
	if subtle.ConstantTimeCompare([]byte(head), []byte(sc.Checkpoint.HeadRecordHash)) != 1 {
		return fmt.Errorf("%w: kill audit diverges at height %d: head %q, checkpoint head %q", anchor.ErrForkDetected, sc.Checkpoint.Height, head, sc.Checkpoint.HeadRecordHash)
	}
	if cfg.exportSha != "" && subtle.ConstantTimeCompare([]byte(sc.Checkpoint.ExportSha256), []byte(cfg.exportSha)) != 1 {
		return fmt.Errorf("%w: checkpoint export %q, want %q", anchor.ErrExportMismatch, sc.Checkpoint.ExportSha256, cfg.exportSha)
	}
	return sink.VerifyInclusion(ctx, receipt, sc)
}

func isSha256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found (want PKCS#8 \"PRIVATE KEY\")")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("unsupported PEM block type %q (want PKCS#8 \"PRIVATE KEY\")", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, want Ed25519 private key", parsed)
	}
	return priv, nil
}

func loadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	// Exact-length binary key before any text treatment: TrimSpace would
	// strip valid whitespace-valued bytes from the edges of a raw public
	// key and corrupt its length.
	if len(data) == ed25519.PublicKeySize {
		return ed25519.PublicKey(append([]byte(nil), data...)), nil
	}
	block, _ := pem.Decode(data)
	if block != nil {
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("unsupported PEM block type %q (want PKIX \"PUBLIC KEY\")", block.Type)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("public key file does not contain an Ed25519 public key")
		}
		return pub, nil
	}
	raw := []byte(strings.TrimSpace(string(data)))
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	return nil, fmt.Errorf("public key file must be PKIX PEM or a raw %d-byte Ed25519 public key", ed25519.PublicKeySize)
}
