// SPDX-License-Identifier: MIT
package main

// Signer anchor: which KEK certificate an update's signature chains to.
//
// A db or dbx update is only accepted by firmware when the certificate that
// signed it chains to a KEK certificate the PC has in its KEK database. Many
// updates are signed under "Microsoft Corporation KEK CA 2011"; the newer ones
// (for example DBXUpdate-20260707 and the 2024 SVN update) are signed under
// "Microsoft Corporation KEK 2K CA 2023". A PC reset to factory defaults from
// before 2024 usually has only the 2011 KEK, so the KEK 2023 files would be
// rejected after earlier files had already been appended. A longer-lived 2024
// update exists in both variants (same payload, different signature) for that
// reason.
//
// This file reads the signer certificate out of the PKCS#7 SignedData blob of
// an EFI_VARIABLE_AUTHENTICATION_2 update and returns its issuer's common name.
// It does not verify the signature; it only identifies the anchor. CheckAuth2
// (authverify.go) does the verification.

import (
	"encoding/asn1"
	"errors"
	"strings"
)

var oidCMSSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// ParseSignerIssuer returns the issuer common name of the certificate that
// signed a PKCS#7 SignedData blob (bare SignedData or ContentInfo wrapper).
func ParseSignerIssuer(sig []byte) (string, error) {
	sd, err := parseSignedData(sig)
	if err != nil {
		return "", err
	}
	if len(sd.certs) == 0 {
		return "", errors.New("SignedData carries no readable certificate")
	}
	for _, si := range sd.signers {
		if signer := si.signerCert(sd.certs); signer != nil {
			cn := strings.TrimSpace(signer.Issuer.CommonName)
			if cn == "" {
				return "", errors.New("signer certificate has no issuer common name")
			}
			return cn, nil
		}
	}
	return "", errors.New("signer certificate not found in the signature")
}

// KEKSubjects returns the lower-cased subject common names of the X.509
// certificates in a KEK variable, or nil when none can be parsed.
func KEKSubjects(kekRaw []byte) map[string]bool {
	out := map[string]bool{}
	for _, c := range TrustCertificates(kekRaw) {
		if cn := strings.TrimSpace(c.Subject.CommonName); cn != "" {
			out[strings.ToLower(cn)] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// AnchorApplicable reports whether an update with the given signer anchor can
// be accepted by a PC whose KEK certificates have the given subjects. An
// unknown anchor or an unreadable KEK is not treated as a mismatch.
func AnchorApplicable(anchor string, kekSubjects map[string]bool) bool {
	if anchor == "" || kekSubjects == nil {
		return true
	}
	return kekSubjects[strings.ToLower(strings.TrimSpace(anchor))]
}

// KEKSubjectsAcrossUpdates returns the KEK certificate subjects a PC can have:
// those in the collected KEK plus those in any KEK state reachable by the
// archive's signed KEK updates. KEK updates are written before db and dbx, so
// an update signed under a KEK certificate that a planned KEK step adds is
// usable. Returns nil when no certificate can be read at all.
func KEKSubjectsAcrossUpdates(kekRaw []byte, kekUpdates []*Update) map[string]bool {
	subjects := KEKSubjects(kekRaw)
	add := func(raw []byte) {
		for sub := range KEKSubjects(raw) {
			if subjects == nil {
				subjects = map[string]bool{}
			}
			subjects[sub] = true
		}
	}
	if len(kekUpdates) == 0 || len(kekRaw) == 0 || len(subjects) == 0 {
		return subjects
	}
	visited := map[[2]uint64]bool{stateKey(kekRaw): true}
	queue := [][]byte{kekRaw}
	for len(queue) > 0 && len(visited) < 64 {
		cur := queue[0]
		queue = queue[1:]
		present := PresentKeys(mustParse(cur))
		for _, u := range kekUpdates {
			next, _, _, serr := SimulateAppendUpdate(cur, u, present)
			if serr != nil || len(next) == len(cur) {
				continue
			}
			h := stateKey(next)
			if visited[h] {
				continue
			}
			visited[h] = true
			add(next)
			queue = append(queue, next)
			if len(visited) >= 64 {
				break
			}
		}
	}
	return subjects
}

// FilterForKEK returns a copy of the archive that keeps, for db and dbx, only
// the signed variants whose signer issuer is in this PC's KEK database (or in
// a KEK state a planned KEK update can reach), plus warnings for payloads that
// had no such variant. KEK updates are not filtered (they are signed by the
// platform key). When the KEK database cannot be read the archive is returned
// unchanged.
func (a *Archive) FilterForKEK(kekRaw []byte) (*Archive, []string) {
	subjects := KEKSubjectsAcrossUpdates(kekRaw, a.ByVar["kek"])
	if subjects == nil {
		return a, nil
	}
	out := &Archive{Dir: a.Dir, ByVar: map[string][]*Update{}, Lookup: map[string]*Update{}, Warnings: append([]string{}, a.Warnings...)}
	var warnings []string
	warned := map[string]bool{}
	for _, v := range archiveVariables {
		list := a.ByVar[v]
		if v == "kek" || v == "pk" {
			out.ByVar[v] = list
			for _, u := range list {
				out.Lookup[u.Path] = u
				out.Lookup[v+"/"+u.Base] = u
			}
			continue
		}
		// Group variants by payload so a payload signed under two KEKs keeps the usable one.
		order := []string{}
		groups := map[string][]*Update{}
		for _, u := range list {
			if _, ok := groups[u.PayloadSHA256]; !ok {
				order = append(order, u.PayloadSHA256)
			}
			groups[u.PayloadSHA256] = append(groups[u.PayloadSHA256], u)
		}
		for _, payload := range order {
			variants := groups[payload]
			var keep []*Update
			for _, u := range variants {
				if AnchorApplicable(u.Anchor, subjects) {
					keep = append(keep, u)
				}
			}
			if len(keep) > 0 {
				out.ByVar[v] = append(out.ByVar[v], keep...)
				for _, u := range keep {
					out.Lookup[u.Path] = u
					out.Lookup[v+"/"+u.Base] = u
				}
				continue
			}
			// No usable variant for this payload: report it once.
			key := v + "/" + payload
			if !warned[key] {
				warned[key] = true
				anchor := variants[0].Anchor
				if anchor == "" {
					anchor = "an unknown KEK"
				}
				warnings = append(warnings, "skipped "+v+" update "+variants[0].Base+" ("+variants[0].Path+"): signed by "+anchor+", which is not in this PC's KEK database")
			}
		}
	}
	out.Warnings = append(out.Warnings, warnings...)
	return out, warnings
}

// FilterKEKByPK returns a copy of the archive whose KEK updates are only those
// the PC's platform key can accept: firmware takes a KEK update only when its
// signer chains to a certificate in PK, and KEK updates are PK-specific (each
// OEM signs its own). A KEK update whose signature this code cannot check is
// kept with a warning. db and dbx are not touched. With no KEK updates or no
// readable PK certificate the archive is returned unchanged.
func (a *Archive) FilterKEKByPK(pkRaw []byte) (*Archive, []string) {
	if len(a.ByVar["kek"]) == 0 {
		return a, nil
	}
	pkCerts := TrustCertificates(pkRaw)
	if len(pkCerts) == 0 {
		return a, nil
	}
	out := &Archive{Dir: a.Dir, ByVar: map[string][]*Update{}, Lookup: map[string]*Update{}, Warnings: append([]string{}, a.Warnings...)}
	for k, u := range a.Lookup {
		if u.Variable != "kek" {
			out.Lookup[k] = u
		}
	}
	for v, list := range a.ByVar {
		if v != "kek" {
			out.ByVar[v] = list
		}
	}
	var warnings []string
	for _, u := range a.ByVar["kek"] {
		keep := true
		if !u.Hypothesis {
			check, err := CheckAuth2(u.Raw, pkCerts)
			switch {
			case err != nil:
				warnings = append(warnings, "KEK update "+u.Base+" ("+u.Path+"): signature not checkable against this PC's PK: "+err.Error())
			case !check.Checkable:
				warnings = append(warnings, "KEK update "+u.Base+" ("+u.Path+"): signature not checkable against this PC's PK: "+check.Reason)
			case check.ChainsTo == "" && !check.ChainCheckable:
				warnings = append(warnings, "KEK update "+u.Base+" ("+u.Path+"): chain to this PC's PK not checkable: "+check.Reason)
			case check.ChainsTo == "":
				keep = false
				who := check.Signer
				if check.Issuer != "" && check.Issuer != check.Signer {
					who += " (issued by " + check.Issuer + ")"
				}
				if strings.TrimSpace(who) == "" {
					who = "an unknown signer"
				}
				warnings = append(warnings, "skipped KEK update "+u.Base+" ("+u.Path+"): signed by "+who+", which does not chain to this PC's PK")
			}
		}
		if !keep {
			continue
		}
		out.ByVar["kek"] = append(out.ByVar["kek"], u)
		out.Lookup[u.Path] = u
		out.Lookup["kek/"+u.Base] = u
	}
	out.Warnings = append(out.Warnings, warnings...)
	return out, warnings
}
