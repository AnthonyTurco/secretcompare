package hasher

import "testing"

func TestJSONFieldsFlattensObjects(t *testing.T) {
	v := []byte(`{"password":"hunter2-example","port":5432,"nested":{"token":"abc"},"hosts":["h1","h2"],"flag":true,"none":null}`)
	fields, ok := JSONFields(v)
	if !ok {
		t.Fatal("expected object to parse")
	}
	want := map[string]string{
		"/password":     "hunter2-example",
		"/nested/token": "abc",
		"/hosts/0":      "h1",
		"/hosts/1":      "h2",
	}
	if len(fields) != len(want) {
		t.Fatalf("fields = %+v, want %d string leaves", fields, len(want))
	}
	for _, f := range fields {
		w, present := want[f.Path]
		if !present {
			t.Errorf("unexpected field %q", f.Path)
			continue
		}
		if string(f.Value) != w {
			t.Errorf("field %q = %q, want %q", f.Path, f.Value, w)
		}
	}
}

func TestJSONFieldsRejectsNonObjects(t *testing.T) {
	for _, v := range []string{`"plain string"`, `["a","b"]`, `42`, `not json`, ``} {
		if _, ok := JSONFields([]byte(v)); ok {
			t.Errorf("%q: expected false, non-object payloads must fall back to whole-value hashing", v)
		}
	}
}

func TestJSONFieldsObjectWithoutStringLeaves(t *testing.T) {
	fields, ok := JSONFields([]byte(`{"port":5432,"ok":true,"none":null}`))
	if !ok {
		t.Fatal("object must parse")
	}
	if len(fields) != 0 {
		t.Errorf("fields = %+v, want none: numbers, bools and nulls are skipped", fields)
	}
}

func TestJSONFieldsToleratesTrailingNewline(t *testing.T) {
	fields, ok := JSONFields([]byte("{\"a\":\"b\"}\n"))
	if !ok || len(fields) != 1 || fields[0].Path != "/a" || string(fields[0].Value) != "b" {
		t.Errorf("fields = %+v, ok = %v", fields, ok)
	}
}

func TestJSONFieldsIsDeterministic(t *testing.T) {
	v := []byte(`{"b":"2","a":"1","c":{"z":"26","y":"25"}}`)
	first, _ := JSONFields(v)
	for i := 0; i < 20; i++ {
		again, _ := JSONFields(v)
		if len(first) != len(again) {
			t.Fatalf("flattening is not deterministic: %+v vs %+v", first, again)
		}
		for j := range first {
			if first[j].Path != again[j].Path || string(first[j].Value) != string(again[j].Value) {
				t.Fatalf("flattening is not deterministic: %+v vs %+v", first, again)
			}
		}
	}
}

func TestFieldValue(t *testing.T) {
	v := []byte(`{"db":{"password":"x"},"hosts":["h"]}`)
	got, ok := FieldValue(v, "/db/password")
	if !ok || string(got) != "x" {
		t.Errorf("FieldValue(db.password) = %q, %v", got, ok)
	}
	got, ok = FieldValue(v, "/hosts/0")
	if !ok || string(got) != "h" {
		t.Errorf("FieldValue(hosts[0]) = %q, %v", got, ok)
	}
	if _, ok := FieldValue(v, "/db/missing"); ok {
		t.Error("missing path must not resolve")
	}
	if _, ok := FieldValue(v, "port"); ok {
		t.Error("non-string leaf must not resolve")
	}
	if _, ok := FieldValue([]byte("not json"), "a"); ok {
		t.Error("non-JSON payload must not resolve")
	}
}

func TestPointerRoundTrip(t *testing.T) {
	data := []byte(`{"a.b":"literal","a":{"b":"nested"},"array[0]":"literalIndex","array":["indexed"],"":"empty","~/":"escaped"}`)
	fields, ok := JSONFields(data)
	if !ok || len(fields) != 6 {
		t.Fatal("missing fields")
	}
	for _, f := range fields {
		v, found := FieldValue(data, f.Path)
		if !found || string(v) != string(f.Value) || f.Path == "" {
			t.Fatal("ambiguous pointer", f.Path)
		}
	}
	if _, ok := JSONFields(append(data, 'x')); ok {
		t.Fatal("accepted trailing input")
	}
}
