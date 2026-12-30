package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/anthonyturco/secretcompare/internal/report"
)

func readReport(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, report.MaxImport+1))
}

func convert(path, format, out string) error {
	data, err := readReport(path)
	if err != nil {
		return err
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	var side []byte
	if ext == "csv" {
		side, err = readReport(path + ".coverage.json")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && len(side) == 0 {
			return errors.New("empty coverage companion")
		}
	}
	d, err := report.Import(ext, data, side)
	if err != nil {
		return err
	}
	if d.Meta.RepeatedFields > 0 {
		fmt.Fprintf(os.Stderr, "CSV import: %d repeated fields combined. %d single-secret groups excluded.\n", d.Meta.RepeatedFields, d.Meta.SingleSecretGroups)
	}
	if d.Meta.CoverageUnknown {
		fmt.Fprintln(os.Stderr, "Missing CSV coverage. Scan totals are unknown.")
	}
	return output(out, format, d)
}
