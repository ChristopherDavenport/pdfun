package ltv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ChristopherDavenport/pdfun/dss"
	"github.com/ChristopherDavenport/pdfun/internal/dts"
	"github.com/ChristopherDavenport/pdfun/tsa"
)

var (
	// ErrNoSignatures is returned for a file without signatures.
	ErrNoSignatures = errors.New("no signatures")
	// ErrIncomplete is returned when validation material could not all be
	// found, or a certificate is revoked.
	ErrIncomplete = errors.New("validation material incomplete")
	// ErrArchive is returned when the B-LT step succeeded but the archive
	// step, the document timestamp and its own material, did not. Augment
	// then returns the B-LT file with it.
	ErrArchive = errors.New("archive timestamp failed")
)

// Level is the PAdES level Augment raises a file to.
type Level int

const (
	// LT adds a DSS with the material for every signature (PAdES B-LT).
	LT Level = iota + 1
	// LTA adds a DSS, then a document timestamp over it (PAdES B-LTA). The
	// DSS holds the timestamp's own material as well where it can, so that
	// nothing follows the timestamp; see Augment. Run it again before the
	// latest timestamp's TSA certificate expires to renew it.
	LTA
)

func (l Level) String() string {
	switch l {
	case LT:
		return "B-LT"
	case LTA:
		return "B-LTA"
	}
	return "none"
}

// AugmentOptions configure Augment.
type AugmentOptions struct {
	Options
	Level Level
	// TSAURL is the RFC 3161 service for the document timestamp (LTA),
	// asked with Options.Client if set, else a plain client: unlike the
	// addresses in certificates, it is the caller's choice. It may be asked
	// for two tokens; see Augment.
	TSAURL string
	// Timestamp, if set, is used instead of TSAURL.
	Timestamp tsa.Func
	// TokenReserve is the space reserved in the file for the document
	// timestamp's token, in bytes; 0 means 16 KiB.
	TokenReserve int
	// AllowIncomplete adds what was found even when the report shows
	// problems. Otherwise a step whose material is incomplete fails, so a
	// file never claims a level its material does not support.
	AllowIncomplete bool
}

// Augment adds long-term validation to the signed PDF in and returns the
// new file, of which in is a prefix, and what collection could not find.
// All its lookups and the document timestamp share one budget
// (Options.Budget, Options.MaxFetches).
//
// For LTA, the document timestamp comes last: Adobe Acrobat and Microsoft Edge
// call a document timestamp invalid when a DSS follows it. What the timestamp
// needs is known only from its token, so when the file lacks some of it, as
// it does when another service made the signature timestamps, Augment adds it
// to the DSS and asks for a second token, and leaves the first out. Only when
// the second cannot be had, or needs other material again, is there a DSS
// after the timestamp; the file is as valid.
//
// For LTA, when the B-LT step succeeds and the archive step fails, Augment
// returns the B-LT file, a report whose Level is LT, and an error wrapping
// ErrArchive and the cause; the caller may keep the file. On any other
// error it returns no file.
func Augment(ctx context.Context, in []byte, opts AugmentOptions) ([]byte, *Report, error) {
	if opts.Level != LT && opts.Level != LTA {
		return nil, nil, fmt.Errorf("unknown level %d", opts.Level)
	}
	if opts.Level == LTA && opts.TSAURL == "" && opts.Timestamp == nil {
		return nil, nil, errors.New("LTA needs a TSA URL or a timestamp function")
	}
	s := newSession(&opts.Options)
	ctx, cancel := context.WithTimeout(ctx, s.budget)
	defer cancel()

	report := &Report{}
	m, err := s.material(ctx, in, &opts, report)
	if err != nil {
		return nil, report, err
	}
	lt, _, err := addDSS(in, m)
	if err != nil {
		return nil, report, err
	}
	report.Level = LT
	if opts.Level == LT {
		return lt, report, nil
	}

	lta, err := s.archive(ctx, in, lt, m, &opts, report)
	if err != nil {
		report.Problems = append(report.Problems, fmt.Sprintf("%v: %v", ErrArchive, err))
		return lt, report, fmt.Errorf("%w: %w", ErrArchive, err)
	}
	report.Level = LTA
	return lta, report, nil
}

// archive returns in with a DSS and a document timestamp over it. lt is in
// with the material m, which its signatures need. What the timestamp itself
// needs is known only from its token, so when lt lacks some of it, it is
// added to the DSS and the timestamp is made anew.
func (s *session) archive(ctx context.Context, in, lt []byte, m dss.Material, opts *AugmentOptions, report *Report) ([]byte, error) {
	first, own, r, err := s.stamp(ctx, lt, opts)
	if err != nil {
		report.merge(r)
		return nil, err
	}
	out, added, err := addDSS(first, own)
	if err != nil {
		report.merge(r)
		return nil, err
	}
	if added > 0 {
		// Without a second token, or with one that less was found for, the
		// first stays, its material after it. One that needs yet other
		// material, as the service signs with several certificates, has that
		// after it.
		m.Certs = append(m.Certs, own.Certs...)
		m.OCSPs = append(m.OCSPs, own.OCSPs...)
		m.CRLs = append(m.CRLs, own.CRLs...)
		base, _, err := addDSS(in, m)
		if err != nil {
			return nil, err
		}
		if second, rest, r2, err := s.stamp(ctx, base, opts); err == nil && r2.missing() <= r.missing() {
			if out, _, err = addDSS(second, rest); err != nil {
				return nil, err
			}
			r = r2
		}
	}
	report.merge(r)
	return out, nil
}

// stamp adds a document timestamp over in, and returns the material that
// the result needs beyond what its DSS holds. There is a report, if an empty
// one, with an error as well.
func (s *session) stamp(ctx context.Context, in []byte, opts *AugmentOptions) ([]byte, dss.Material, *Report, error) {
	ask := opts.Timestamp
	if ask == nil {
		client := opts.Client
		if client == nil {
			client = &http.Client{Timeout: 30 * time.Second}
		}
		ask = tsa.New(client, opts.TSAURL)
	}
	report := &Report{}
	var upd bytes.Buffer
	err := dts.Append(&upd, bytes.NewReader(in), int64(len(in)), func(digest []byte) ([]byte, error) {
		return ask(ctx, digest)
	}, opts.TokenReserve)
	if err != nil {
		return nil, dss.Material{}, report, fmt.Errorf("document timestamp: %w", err)
	}
	out := append(bytes.Clone(in), upd.Bytes()...)
	m, err := s.material(ctx, out, opts, report)
	if err != nil {
		return nil, dss.Material{}, report, err
	}
	return out, m, report, nil
}

// material collects what every signature in in needs and its DSS lacks.
func (s *session) material(ctx context.Context, in []byte, opts *AugmentOptions, report *Report) (dss.Material, error) {
	m, r, err := s.collect(ctx, bytes.NewReader(in), int64(len(in)))
	if err != nil {
		return dss.Material{}, err
	}
	report.merge(r)
	if !r.Complete() && !opts.AllowIncomplete {
		return dss.Material{}, fmt.Errorf("%w: %s", ErrIncomplete, strings.Join(append(r.Revoked, r.Problems...), "; "))
	}
	return m, nil
}

// addDSS returns in with m added to its DSS, and how many items were new.
func addDSS(in []byte, m dss.Material) ([]byte, int, error) {
	var upd bytes.Buffer
	n, err := dss.Update(&upd, bytes.NewReader(in), int64(len(in)), m)
	if err != nil {
		return nil, 0, err
	}
	return append(bytes.Clone(in), upd.Bytes()...), n, nil
}
