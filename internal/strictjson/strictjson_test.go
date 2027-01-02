package strictjson_test

import (
	"encoding/json"
	"testing"

	"github.com/TatiShayo/promptwall/internal/strictjson"
)

func TestCheckRejectsAmbiguousJSON(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid_object", `{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}`, false},
		{"duplicate_exact", `{"a":1,"a":2}`, true},
		{"duplicate_case", `{"args":"safe","ARGS":"evil"}`, true},
		{"trailing_data", `{"a":1}{"b":2}`, true},
		{"deep_nesting", `[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]`, true},
	}
	for _, tc := range cases {
		err := strictjson.Check([]byte(tc.input))
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func FuzzStrictJSONCheck(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"a":1,"b":[true,false,null,"str"]}`),
		[]byte(`{"a":1,"A":2}`),
		[]byte(`{"k":"v"} trailing`),
		[]byte(`[[[[[1]]]]]`),
		[]byte(``),
		[]byte(`{"\u0061":1,"a":2}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := strictjson.Check(data); err == nil {
			if !json.Valid(data) {
				t.Fatalf("strictjson.Check accepted invalid JSON: %q", data)
			}
			var out any
			if err := strictjson.Unmarshal(data, &out); err != nil {
				t.Fatalf("strictjson.Check passed but Unmarshal failed: %v (data=%q)", err, data)
			}
		}
	})
}

func BenchmarkStrictJSONCheck(b *testing.B) {
	payload := []byte(`{"model":"gpt-4o","messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":"Summarize Q3."}],"temperature":0.2}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := strictjson.Check(payload); err != nil {
			b.Fatal(err)
		}
	}
}
