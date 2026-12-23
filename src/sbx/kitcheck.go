// SPDX-License-Identifier: MIT
package main

// `sbx kit-check`: does every step of a kit carry a signature the locked PC's
// firmware will accept? It needs no firmware access, so it can run on the
// technician's PC, on the USB copy, and again before the first write.

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// kitTrust is the set of certificates a step's signer must lead to.
type kitTrust struct {
	certs    []*x509.Certificate
	unusable int // entries that could not be read, so a missing chain proves nothing
}

func (t *kitTrust) add(raw []byte) {
	certs, unusable := readTrustDatabase(raw)
	t.certs = append(t.certs, certs...)
	t.unusable += unusable
}

// RunKitCheck replays the kit and checks the signature of every step. It
// returns (0, summary) or (2, what is wrong).
//
// Trust for db and dbx steps is the KEK (from trustFromDir, else the kit's
// expect-KEK.bin) plus the KEK the kit's own KEK steps end at. Trust for KEK
// steps is the PK. trustFromDir is an evidence or snapshot folder, or "".
// A signature or chain that cannot be checked is a warning, never a failure.
func RunKitCheck(kitDir, trustFromDir string) (int, string) {
	plan, err := LoadKitPlan(kitDir)
	if err != nil {
		return 2, "kit-check FAILED: " + err.Error()
	}
	var failures, warnings []string
	fail := func(format string, args ...any) { failures = append(failures, fmt.Sprintf(format, args...)) }
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }

	outside := map[string][]byte{}
	if trustFromDir != "" {
		vars, verr := LoadReferenceVars(trustFromDir)
		if verr != nil {
			warn("%v", verr)
		}
		outside = vars
	}
	trustVariable := func(name string) []byte {
		if raw := outside[name]; len(raw) > 0 {
			return raw
		}
		if trustFromDir != "" {
			warn("no %s in %s; using the kit's own copy", name, trustFromDir)
		}
		exp, ok := plan.Expect[name]
		if !ok {
			return nil
		}
		raw, rerr := os.ReadFile(filepath.Join(kitDir, exp.File))
		if rerr != nil {
			warn("%s is missing from the kit", exp.File)
			return nil
		}
		if sha256Hex(raw) != exp.SHA256 {
			fail("%s does not match plan.json", exp.File)
			return nil
		}
		return raw
	}

	// Replay every variable first: the KEK state decides who may sign db and dbx.
	needPK, needKEK := false, false
	var plannedKEK []byte
	for _, kv := range plan.Variables {
		name := firmwareNameFor(kv.Variable)
		if kv.FirmwareName != name {
			fail("plan.json writes %s to the firmware variable %q", kv.Variable, kv.FirmwareName)
			continue
		}
		target, terr := os.ReadFile(filepath.Join(kitDir, kv.TargetFile))
		if terr != nil {
			fail("%s is missing from the kit", kv.TargetFile)
			continue
		}
		stages, serr := kitStagesWithMode(kitDir, kv, target, plan.AppendMode)
		if serr != nil {
			fail("%v", serr)
			continue
		}
		if name == "KEK" {
			plannedKEK = stages[len(stages)-1]
			needPK = needPK || len(kv.Steps) > 0
		} else {
			needKEK = needKEK || len(kv.Steps) > 0
		}
	}
	if len(failures) > 0 {
		return 2, kitCheckMessage("kit-check FAILED: "+strings.Join(failures, "; "), warnings)
	}
	trust := map[string]*kitTrust{"KEK": {}, "PK": {}}
	if needPK {
		trust["PK"].add(trustVariable("PK"))
	}
	if needKEK {
		// With KEK steps in the plan the kit has no expect-KEK.bin; the replayed
		// state already contains the KEK the PC starts from.
		if plannedKEK == nil || len(outside["KEK"]) > 0 {
			trust["KEK"].add(trustVariable("KEK"))
		}
		trust["KEK"].add(plannedKEK)
	}
	for _, name := range []string{"KEK", "PK"} {
		needed := (name == "KEK" && needKEK) || (name == "PK" && needPK)
		if needed && len(trust[name].certs) == 0 {
			warn("no readable %s certificate, so it was not checked that this PC accepts the signers", name)
		}
	}

	verified, unchecked := 0, 0
	for _, kv := range plan.Variables {
		signedBy := "KEK"
		if kv.FirmwareName == "KEK" {
			signedBy = "PK"
		}
		t := trust[signedBy]
		for _, st := range kv.Steps {
			raw, rerr := os.ReadFile(filepath.Join(kitDir, st.File))
			if rerr != nil {
				fail("step %d (%s): %v", st.Index, st.File, rerr)
				continue
			}
			c, cerr := CheckAuth2(raw, t.certs)
			if cerr != nil {
				fail("step %d (%s): %v", st.Index, st.File, cerr)
				continue
			}
			switch {
			case c.SignedFor != "" && c.SignedFor != kv.FirmwareName:
				fail("step %d (%s) is signed for %s but the plan writes it to %s", st.Index, st.File, c.SignedFor, kv.FirmwareName)
				continue
			case !c.Checkable:
				unchecked++
				warn("step %d (%s) not checkable: %s", st.Index, st.File, c.Reason)
				continue
			case !c.SigOK:
				fail("step %d (%s): %s", st.Index, st.File, c.Reason)
				continue
			case len(t.certs) > 0 && c.ChainsTo == "" && t.unusable == 0:
				fail("step %d (%s): %s in the PC's %s", st.Index, st.File, c.Reason, signedBy)
				continue
			case len(t.certs) > 0 && c.ChainsTo == "":
				unchecked++
				warn("step %d (%s) not checkable: %s, but the %s has entries that could not be read", st.Index, st.File, c.Reason, signedBy)
				continue
			}
			if c.Attributes != varAttrAuthAppend {
				fail("step %d (%s) is signed for attributes 0x%02x; apply writes with 0x%02x, which firmware would refuse", st.Index, st.File, c.Attributes, varAttrAuthAppend)
				continue
			}
			verified++
		}
	}
	if len(failures) > 0 {
		return 2, kitCheckMessage("kit-check FAILED: "+strings.Join(failures, "; "), warnings)
	}
	msg := fmt.Sprintf("kit-check OK: %d steps verified", verified)
	if unchecked > 0 {
		msg += fmt.Sprintf(", %d not checkable", unchecked)
	}
	return 0, kitCheckMessage(msg, warnings)
}

func kitCheckMessage(msg string, warnings []string) string {
	if len(warnings) > 0 {
		msg += ". Warnings: " + strings.Join(warnings, "; ")
	}
	return msg
}
