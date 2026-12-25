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
	// LTA adds a DSS, then a document timestamp over it, then a DSS with the
	// timestamp's own material (PAdES B-LTA). Run it again before the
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
	// addresses in certificates, it is the caller's choice.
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
	lt, err := s.addDSS(ctx, in, &opts, report)
	if err != nil {
		return nil, report, err
	}
	report.Level = LT
	if opts.Level == LT {
		return lt, report, nil
	}

	lta, err := s.archive(ctx, lt, &opts, report)
	if err != nil {
		report.Problems = append(report.Problems, fmt.Sprintf("%v: %v", ErrArchive, err))
		return lt, report, fmt.Errorf("%w: %w", ErrArchive, err)
	}
	report.Level = LTA
	return lta, report, nil
}

// archive adds a document timestamp over in, then the DSS for it.
func (s *session) archive(ctx context.Context, in []byte, opts *AugmentOptions, report *Report) ([]byte, error) {
	stamp := opts.Timestamp
	if stamp == nil {
		client := opts.Client
		if client == nil {
			client = &http.Client{Timeout: 30 * time.Second}
		}
		stamp = tsa.New(client, opts.TSAURL)
	}
	var upd bytes.Buffer
	err := dts.Append(&upd, bytes.NewReader(in), int64(len(in)), func(digest []byte) ([]byte, error) {
		return stamp(ctx, digest)
	}, opts.TokenReserve)
	if err != nil {
		return nil, fmt.Errorf("document timestamp: %w", err)
	}
	return s.addDSS(ctx, append(bytes.Clone(in), upd.Bytes()...), opts, report)
}

// addDSS collects for every signature in in and adds what is new.
func (s *session) addDSS(ctx context.Context, in []byte, opts *AugmentOptions, report *Report) ([]byte, error) {
	m, r, err := s.collect(ctx, bytes.NewReader(in), int64(len(in)))
	if err != nil {
		return nil, err
	}
	report.merge(r)
	if !r.Complete() && !opts.AllowIncomplete {
		return nil, fmt.Errorf("%w: %s", ErrIncomplete, strings.Join(append(r.Revoked, r.Problems...), "; "))
	}
	var upd bytes.Buffer
	if _, err := dss.Update(&upd, bytes.NewReader(in), int64(len(in)), m); err != nil {
		return nil, err
	}
	return append(bytes.Clone(in), upd.Bytes()...), nil
}
