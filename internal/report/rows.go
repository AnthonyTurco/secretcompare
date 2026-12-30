package report

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"

	"github.com/xuri/excelize/v2"
)

// WriteRows renders display-only extracts. These can contain a single location
// from a larger finding. Never add the re-importable workbook snapshot.
func WriteRows(w io.Writer, format string, data []byte) error {
	var v struct {
		Columns []string   `json:"columns"`
		Rows    [][]string `json:"rows"`
	}
	invalid := errors.New("invalid filtered rows")
	if json.Unmarshal(data, &v) != nil || len(v.Columns) == 0 || len(v.Columns) > 32 || len(v.Rows) == 0 || len(v.Rows) > 1000000/len(v.Columns) {
		return invalid
	}
	for _, row := range v.Rows {
		if len(row) != len(v.Columns) {
			return invalid
		}
	}
	if format == "csv" {
		cw := csv.NewWriter(w)
		for _, row := range append([][]string{v.Columns}, v.Rows...) {
			for i, value := range row {
				row[i] = csvCell(value)
			}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()
	}
	if format != "xlsx" {
		return invalid
	}
	f := excelize.NewFile()
	defer f.Close()
	s := sheet{name: "Filtered rows", widths: make([]float64, len(v.Columns))}
	if err := f.SetSheetName("Sheet1", s.name); err != nil {
		return err
	}
	for i := range s.widths {
		s.widths[i] = 28
	}
	for _, row := range append([][]string{v.Columns}, v.Rows...) {
		cells := make([]any, len(row))
		for j, value := range row {
			cells[j] = value
		}
		s.rows = append(s.rows, cells)
	}
	style, err := headerStyle(f)
	if err != nil {
		return err
	}
	if err = writeSheet(f, s, style, 0); err != nil {
		return err
	}
	return f.Write(w)
}
