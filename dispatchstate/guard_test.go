package dispatchstate

// Guard tests (design v8 §3.5/§8.6, base tests 6/7, T-B7), grounded
// in the real Commit 1 symbols (module ares):
//
//   - No exported Authority/dispatchstate API accepts context.Context
//     or a func. Identity exemptions, documented: CancellationFromContext
//     is the single extraction point (ctx in, concrete Cancellation
//     out); Config.Recorder is the injected evidence sink whose
//     Append(ctx, ...) is called only by the writer goroutine outside
//     the boundary; error returns/params are plain values.
//   - CancellationFromContext callers allowlisted: broker
//     CommitExecution only (planner passes ctx to the broker; there is
//     no planner extraction point in Commit 1).
//   - ReserveAuditEvent has no production caller yet (dispatcher
//     outcome/admin-rejection/kill-relay wiring is a later commit);
//     the guard pins zero callers so wiring must update the allowlist
//     deliberately per §8.6.
//   - go statements: the sequencer writer goroutine is
//     design-required (§6.2 single ordered writer, launched in
//     NewAuthority). The guard therefore forbids go statements in
//     boundary-method bodies and everywhere outside the known seams:
//     NewAuthority (writer), broker Dispatch (lease watchdog),
//     planner Start (pipe connection). In particular there is no
//     asynchronous context bridge in the commit path.
//   - No WithBoundary, no Lease.Consume bypass, no runtime.Stack
//     goroutine-identity tricks, no stray stateMu/sequencer fields in
//     broker/planner (mutable dispatch state lives only in Authority).
//
// The scan fails closed: missing directories/files or parse errors
// are violations, never silently skipped. A fixture test plants
// violations in a temp tree and asserts the guard catches them.

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate guard test file")
	}
	root := filepath.Dir(filepath.Dir(file)) // dispatchstate/ -> module root
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root %s has no go.mod: %v", root, err)
	}
	return root
}

var guardRequiredFiles = []string{
	"dispatchstate/authority.go", "dispatchstate/sequencer.go", "dispatchstate/cancel.go",
	"broker/broker.go", "planner/state.go", "planner/dispatcher.go",
}

// scanTree returns guard violations for the tree at root. It is the
// exact logic the fixture test exercises against a planted tree.
func scanTree(root string) []string {
	var violations []string
	add := func(format string, args ...any) {
		violations = append(violations, fmt.Sprintf(format, args...))
	}
	for _, rel := range guardRequiredFiles {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			add("missing required file %s (fail closed)", rel)
		}
	}
	for _, dir := range []string{"dispatchstate", "broker", "planner"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			add("missing directory %s (fail closed): %v", dir, err)
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			rel := dir + "/" + name
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, 0)
			if err != nil {
				add("%s: parse error (fail closed): %v", rel, err)
				continue
			}
			scanFile(rel, dir, file, add)
		}
	}
	sort.Strings(violations)
	return violations
}

func exprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(e.X)
	case *ast.ArrayType:
		return "[]" + exprString(e.Elt)
	case *ast.MapType:
		return "map[" + exprString(e.Key) + "]" + exprString(e.Value)
	case *ast.ChanType:
		return "chan " + exprString(e.Value)
	case *ast.FuncType:
		return "func(...)"
	case *ast.InterfaceType:
		return "interface{...}"
	case *ast.StructType:
		return "struct{...}"
	case *ast.Ellipsis:
		return "..." + exprString(e.Elt)
	default:
		return fmt.Sprintf("%T", expr)
	}
}

func scanFile(rel, dir string, file *ast.File, add func(string, ...any)) {
	// Struct field rules (broker/planner stray state; sequencer types).
	ast.Inspect(file, func(n ast.Node) bool {
		st, ok := n.(*ast.StructType)
		if !ok || st.Fields == nil {
			return true
		}
		for _, field := range st.Fields.List {
			typeStr := exprString(field.Type)
			for _, name := range field.Names {
				if dir != "dispatchstate" && (name.Name == "stateMu" || name.Name == "sequencer") {
					add("%s: stray dispatch-state field %s (state lives in Authority only)", rel, name.Name)
				}
			}
			if dir != "dispatchstate" && strings.Contains(typeStr, "auditSequencer") {
				add("%s: sequencer type %s outside dispatchstate", rel, typeStr)
			}
			if typeStr == "dispatchstate.Authority" {
				add("%s: Authority held by value (must be the single shared *Authority)", rel)
			}
		}
		return true
	})

	for _, decl := range file.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		funcName := ""
		if isFunc {
			funcName = fn.Name.Name
			// R8: exported dispatchstate API surface. Exemptions:
			// CancellationFromContext (extraction point) and
			// MemoryRecorder methods (Recorder sink implementation,
			// called only by the writer goroutine).
			recv := ""
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				recv = exprString(fn.Recv.List[0].Type)
			}
			if dir == "dispatchstate" && ast.IsExported(funcName) && funcName != "CancellationFromContext" && recv != "*MemoryRecorder" {
				for _, list := range []*ast.FieldList{fn.Type.Params, fn.Type.Results} {
					if list == nil {
						continue
					}
					for _, field := range list.List {
						ast.Inspect(field.Type, func(n ast.Node) bool {
							switch e := n.(type) {
							case *ast.FuncType:
								add("%s: exported %s has func type in signature (no callback API)", rel, funcName)
							case *ast.SelectorExpr:
								if exprString(e) == "context.Context" {
									add("%s: exported %s accepts/returns context.Context", rel, funcName)
								}
							}
							return true
						})
					}
				}
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch e := n.(type) {
			case *ast.Ident:
				if e.Name == "WithBoundary" {
					add("%s: WithBoundary present in %s (callback boundary forbidden)", rel, funcName)
				}
			case *ast.GoStmt:
				allowed := (rel == "dispatchstate/authority.go" && funcName == "NewAuthority") ||
					(rel == "broker/broker.go" && funcName == "Dispatch") ||
					(rel == "planner/dispatcher.go" && funcName == "Start")
				if !allowed {
					add("%s: go statement in %s outside known seams (writer/watchdog/connection); no bridge goroutines", rel, funcName)
				}
			case *ast.SelectorExpr:
				sel := e.Sel.Name
				switch sel {
				case "Consume":
					add("%s: .Consume call in %s (consumption only via CommitLease)", rel, funcName)
				case "CancellationFromContext":
					if !(rel == "broker/broker.go" && funcName == "CommitExecution") {
						add("%s: CancellationFromContext caller %s not allowlisted (broker CommitExecution only)", rel, funcName)
					}
				case "ReserveAuditEvent":
					if dir != "dispatchstate" {
						add("%s: ReserveAuditEvent caller %s not allowlisted (no production caller in Commit 1; §8.6 wiring must update guard)", rel, funcName)
					}
				case "Stack":
					if exprString(e.X) == "runtime" && dir != "planner" {
						add("%s: runtime.Stack in %s (no goroutine-identity enforcement)", rel, funcName)
					}
				case "Done", "Deadline", "Err":
					x := exprString(e.X)
					if x == "ctx" || x == "dispatchCtx" || x == "waitCtx" {
						if !ctxExtractionAllowed(rel, funcName, sel) {
							add("%s: context extraction %s.%s in %s not allowlisted", rel, x, sel, funcName)
						}
					}
				}
			}
			return true
		})
	}
}

func ctxExtractionAllowed(rel, funcName, sel string) bool {
	if rel == "dispatchstate/cancel.go" {
		return true // the single extraction point
	}
	switch rel {
	case "broker/broker.go":
		return (funcName == "Dispatch" && sel == "Err") ||
			(funcName == "CommitExecution" && sel == "Err") ||
			(funcName == "watchdog" && sel == "Done")
	case "planner/dispatcher.go":
		switch funcName {
		case "runConnection":
			return sel == "Done"
		case "WaitConnected", "emit", "Dispatch":
			return sel == "Done" || sel == "Err"
		}
	}
	return false
}

func TestGuardRealTree(t *testing.T) {
	violations := scanTree(moduleRoot(t))
	for _, v := range violations {
		t.Error(v)
	}
}

// Guard fixture: planted violations in a temp tree must fail the
// guard; a clean minimal tree must pass; missing dirs fail closed.
func TestGuardFixturePlantedViolations(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range guardRequiredFiles {
		pkg := strings.Split(rel, "/")[0]
		write(rel, "package "+pkg+"\n")
	}
	if v := scanTree(root); len(v) != 0 {
		t.Fatalf("clean fixture tree violations: %v", v)
	}
	write("dispatchstate/evil.go", `package dispatchstate

import "context"

var _ = WithBoundary

func (a *Authority) Evil(ctx context.Context) {
	go func() {}()
}
`)
	write("broker/evil.go", `package broker

type Evil struct{ stateMu int }

func EvilFn() {
	_ = dispatchstate.CancellationFromContext
	_ = lease.Consume()
	_ = auth.ReserveAuditEvent
}
`)
	write("planner/evil.go", `package planner

type Evil struct{ sequencer int }
`)
	violations := scanTree(root)
	joined := strings.Join(violations, "\n")
	for _, want := range []string{
		"WithBoundary", "context.Context", "go statement",
		"stateMu", "CancellationFromContext", ".Consume",
		"ReserveAuditEvent", "sequencer",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("planted violation %q not caught; violations:\n%s", want, joined)
		}
	}
	// Fail closed on missing tree.
	if v := scanTree(filepath.Join(root, "does-not-exist")); len(v) == 0 {
		t.Fatal("missing tree must fail closed with violations")
	}
}

// Exported-only type walk over the Authority API: no context.Context,
// no func types, with the documented identity exemptions.
func TestGuardExportedTypeWalk(t *testing.T) {
	recorderType := reflect.TypeOf((*Recorder)(nil)).Elem()
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	ctxType := reflect.TypeOf((*context.Context)(nil)).Elem()
	var walk func(typ reflect.Type, path string, seen map[reflect.Type]bool)
	walk = func(typ reflect.Type, path string, seen map[reflect.Type]bool) {
		if typ == recorderType {
			return // exemption: injected sink, writer-only, outside boundary
		}
		if typ == errorType {
			return // plain value
		}
		if typ == ctxType {
			t.Errorf("%s: context.Context in exported API", path)
			return
		}
		if seen[typ] {
			return
		}
		seen[typ] = true
		switch typ.Kind() {
		case reflect.Func:
			t.Errorf("%s: func type %s in exported API (no callback API)", path, typ)
		case reflect.Ptr, reflect.Slice, reflect.Array, reflect.Chan:
			walk(typ.Elem(), path, seen)
		case reflect.Map:
			walk(typ.Key(), path, seen)
			walk(typ.Elem(), path, seen)
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				if f.IsExported() {
					walk(f.Type, path+"."+f.Name, seen)
				}
			}
		case reflect.Interface:
			for i := 0; i < typ.NumMethod(); i++ {
				m := typ.Method(i)
				walk(m.Type, path+"."+m.Name, seen)
			}
		}
	}
	authType := reflect.TypeOf(&Authority{})
	for i := 0; i < authType.NumMethod(); i++ {
		m := authType.Method(i)
		for j := 0; j < m.Type.NumIn(); j++ {
			walk(m.Type.In(j), "Authority."+m.Name+" arg", map[reflect.Type]bool{})
		}
		for j := 0; j < m.Type.NumOut(); j++ {
			walk(m.Type.Out(j), "Authority."+m.Name+" result", map[reflect.Type]bool{})
		}
	}
	// Exported value types reachable from the API.
	for _, v := range []any{Config{}, MintRequest{}, LeaseHandle{}, AuditTicket{},
		Cancellation{}, SafetyRegistration{}, RevocationOutcome{}, TerminationReport{},
		RingEntry{}, SummarySnapshot{}, LeaseInfo{}, AuditEvent{}, FailureDiagnostic{},
		StampedRecord{}, UnresolvedSlot{}} {
		walk(reflect.TypeOf(v), reflect.TypeOf(v).Name(), map[reflect.Type]bool{})
	}
}

// Pin the reviewed Authority method surface exactly; any addition
// must be a deliberate, reviewed change to this list.
func TestGuardAuthoritySurfacePinned(t *testing.T) {
	want := []string{
		"AcceptRevocation", "AdmissionClosed", "AdmitMint", "BeginShutdown",
		"CommitLease", "CurrentScope", "Degraded", "DeliverAndWait", "DeliverAudit",
		"Drain", "EvidenceSeqExhausted", "ExitCode", "FailAudit",
		"FinalizeTerminationReport", "Generation", "Healthy", "InstanceID",
		"Kill", "KillDetail", "KillLease", "KillReceived", "LeaseInfo",
		"MarkDegraded", "MarkEvidenceSeqExhausted", "MarkSequenceExhausted",
		"RegisterAdminHandler", "RegisteredScopeID", "ReleaseLease",
		"ReserveAuditEvent", "Revoke", "Revoked", "Rotate", "Scope",
		"SequenceExhausted", "SequenceHighWater", "SetGeneration",
		"ShutdownSummary", "WaitAudit",
	}
	authType := reflect.TypeOf(&Authority{})
	var got []string
	for i := 0; i < authType.NumMethod(); i++ {
		got = append(got, authType.Method(i).Name)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Authority surface changed:\ngot  %v\nwant %v", got, want)
	}
	// Opaque handles expose no exported fields to forge.
	for _, v := range []any{AuditTicket{}, LeaseHandle{}, Cancellation{}, SafetyRegistration{}} {
		typ := reflect.TypeOf(v)
		for i := 0; i < typ.NumField(); i++ {
			if typ.Field(i).IsExported() {
				t.Errorf("%s has exported field %s (handle must stay opaque)", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}
