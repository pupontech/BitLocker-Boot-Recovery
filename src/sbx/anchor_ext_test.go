// SPDX-License-Identifier: MIT
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKEKUpdateFilteredByPK(t *testing.T) {
	pk := newRSAID(t, "This PC PK", nil, 0)
	otherPK := newRSAID(t, "Other OEM PK", nil, 0)
	kekSigner := newRSAID(t, "OEM KEK signer", pk, 0) // issued by this PC's PK
	newKEK := newRSAID(t, "New KEK", nil, 0)
	payload := certDatabase(newKEK.cert)

	dir := t.TempDir()
	for name, raw := range map[string][]byte{
		"ours.bin":   signAuth2(t, pk, "KEK", payload, signOptions{}),
		"chain.bin":  signAuth2(t, kekSigner, "KEK", payload, signOptions{extraCerts: nil}),
		"theirs.bin": signAuth2(t, otherPK, "KEK", payload, signOptions{}),
		"opaque.bin": fakeUpdateBytes(payload),
	} {
		writeTestFile(t, dir, "kek/"+name, raw)
	}
	writeTestFile(t, dir, "dbx/d.bin", fakeUpdateBytes(shaList(fakeRecord(0x55, 1))))
	arch, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}

	filtered, warnings := arch.FilterKEKByPK(certDatabase(pk.cert))
	var kept []string
	for _, u := range filtered.ByVar["kek"] {
		kept = append(kept, u.Base)
	}
	if strings.Join(kept, " ") != "chain.bin opaque.bin ours.bin" {
		t.Fatalf("kept %v; warnings %v", kept, warnings)
	}
	if filtered.Lookup["kek/theirs.bin"] != nil || filtered.Lookup["kek/ours.bin"] == nil {
		t.Fatal("Lookup not filtered")
	}
	if len(filtered.ByVar["dbx"]) != 1 || filtered.Lookup["dbx/d.bin"] == nil {
		t.Fatal("dbx changed")
	}
	if len(arch.ByVar["kek"]) != 4 {
		t.Fatal("the original archive was changed")
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "skipped KEK update theirs.bin (kek/theirs.bin): signed by Other OEM PK, which does not chain to this PC's PK") {
		t.Errorf("no skip warning in:\n%s", joined)
	}
	if !strings.Contains(joined, "opaque.bin") || !strings.Contains(joined, "not checkable") {
		t.Errorf("no not-checkable warning in:\n%s", joined)
	}
	if strings.Contains(joined, "ours.bin") || strings.Contains(joined, "chain.bin") {
		t.Errorf("a good update has a warning:\n%s", joined)
	}
	if !strings.Contains(strings.Join(filtered.Warnings, "\n"), "theirs.bin") {
		t.Error("warnings not recorded on the archive")
	}

	// No readable PK, or no KEK updates: unchanged.
	if same, w := arch.FilterKEKByPK([]byte{1, 2, 3}); same != arch || w != nil {
		t.Fatal("unreadable PK changed the archive")
	}
	if err := os.RemoveAll(filepath.Join(dir, "kek")); err != nil {
		t.Fatal(err)
	}
	noKEK, err := LoadArchive(dir)
	if err != nil {
		t.Fatal(err)
	}
	if same, w := noKEK.FilterKEKByPK(certDatabase(pk.cert)); same != noKEK || w != nil {
		t.Fatal("an archive without KEK updates changed")
	}
}
