package console

import (
	"bytes"
	"io"
	"net/http"
	"strconv"

	"github.com/anthonyturco/secretcompare/internal/report"
)

// Both files are sent in a single bounded body. Never persist browser uploads
// or use their names as paths on the scanner host.
func exchange(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, report.MaxImport))
	if err != nil {
		http.Error(w, "Choose reports up to 32 MiB combined.", 413)
		return
	}
	n := len(raw)
	if size := r.Header.Get("X-Report-Bytes"); size != "" {
		n, err = strconv.Atoi(size)
		if err != nil || n <= 0 || n >= len(raw) {
			http.Error(w, "Invalid coverage attachment.", 400)
			return
		}
	}
	q := r.URL.Query()
	if q.Get("from") == "rows" {
		var buf bytes.Buffer
		to := q.Get("to")
		if n != len(raw) || report.WriteRows(&buf, to, raw) != nil {
			http.Error(w, "Cannot save these rows. Reduce the selection or use JSON.", 422)
			return
		}
		if to == "xlsx" {
			w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
		} else {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		}
		w.Write(buf.Bytes())
		return
	}
	d, err := report.Import(q.Get("from"), raw[:n], raw[n:])
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	var buf bytes.Buffer
	switch q.Get("to") {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		err = report.WriteJSON(&buf, d)
	case "coverage":
		w.Header().Set("Content-Type", "application/json")
		d, err = report.CSVCompanion(d)
		if err == nil {
			err = report.WriteJSON(&buf, d)
		}
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		err = report.WriteCSV(&buf, d)
	case "xlsx":
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
		err = report.WriteWorkbook(&buf, d)
	default:
		http.Error(w, "Unsupported report format.", 400)
		return
	}
	if err != nil {
		http.Error(w, "Cannot create this report. Check spreadsheet limits or save JSON.", 422)
		return
	}
	w.Write(buf.Bytes())
}
