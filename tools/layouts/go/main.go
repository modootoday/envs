// Reference harness for the Go readers: reads JSON lines {mode, files, env} on stdin, runs the
// pinned reader named by mode and prints one JSON line {ok, error, units} per case. Files are
// hex so any byte survives. Test tooling only; every value it sees is fake.
//
// Modes: compose, compose-lookup-set, compose-lookup-empty (compose-go ParseWithLookup),
// compose-raw (docker/cli kvfile), direnv-dotenv (direnv pkg/dotenv), expand-compose
// (compose-go GetEnvFromFile), expand-direnv (direnv Parse over an environment).
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	cg "github.com/compose-spec/compose-go/v2/dotenv"
	direnv "github.com/direnv/direnv/v2/pkg/dotenv"
	"github.com/docker/cli/pkg/kvfile"
	"github.com/sirupsen/logrus"
)

type request struct {
	Mode  string            `json:"mode"`
	Files []string          `json:"files"`
	Env   map[string]string `json:"env"`
}

type result struct {
	Ok    bool                `json:"ok"`
	Error string              `json:"error,omitempty"`
	Units []map[string]string `json:"units,omitempty"`
}

func fail(err error) result {
	return result{Ok: false, Error: err.Error()}
}

func one(m map[string]string, err error) result {
	if err != nil {
		return fail(err)
	}
	return result{Ok: true, Units: []map[string]string{m}}
}

func lookupAll(value string, found bool) cg.LookupFn {
	return func(string) (string, bool) { return value, found }
}

func run(req request, files [][]byte, dir string) result {
	switch req.Mode {
	case "compose":
		return one(cg.ParseWithLookup(bytes.NewReader(files[0]), lookupAll("", false)))
	case "compose-lookup-set":
		return one(cg.ParseWithLookup(bytes.NewReader(files[0]), lookupAll("v", true)))
	case "compose-lookup-empty":
		return one(cg.ParseWithLookup(bytes.NewReader(files[0]), lookupAll("", true)))
	case "compose-raw":
		lines, err := kvfile.ParseFromReader(bytes.NewReader(files[0]), func(string) (string, bool) { return "", false })
		if err != nil {
			return fail(err)
		}
		m := map[string]string{}
		for _, l := range lines {
			k, v, _ := strings.Cut(l, "=")
			m[k] = v
		}
		return result{Ok: true, Units: []map[string]string{m}}
	case "direnv-dotenv":
		os.Clearenv()
		return one(direnv.Parse(string(files[0])))
	case "expand-compose":
		var paths []string
		for i, f := range files {
			p := filepath.Join(dir, fmt.Sprintf("f%d.env", i))
			if err := os.WriteFile(p, f, 0o600); err != nil {
				return fail(err)
			}
			paths = append(paths, p)
		}
		env := req.Env
		if env == nil {
			env = map[string]string{}
		}
		return one(cg.GetEnvFromFile(env, paths))
	case "expand-direnv":
		// The stdlib dotenv exports each file before the next one reads it.
		os.Clearenv()
		for k, v := range req.Env {
			os.Setenv(k, v)
		}
		r := result{Ok: true}
		for _, f := range files {
			m, err := direnv.Parse(string(f))
			if err != nil {
				return fail(err)
			}
			for k, v := range m {
				os.Setenv(k, v)
			}
			r.Units = append(r.Units, m)
		}
		return r
	}
	return result{Ok: false, Error: "unknown mode " + req.Mode}
}

func main() {
	logrus.SetOutput(io.Discard)
	dir, err := os.MkdirTemp("", "layouts-go")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer os.RemoveAll(dir)
	out := bufio.NewWriter(os.Stdout)
	dec := json.NewDecoder(bufio.NewReader(os.Stdin))
	for {
		var req request
		if err := dec.Decode(&req); err == io.EOF {
			break
		} else if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		files := make([][]byte, len(req.Files))
		for i, h := range req.Files {
			b, err := hex.DecodeString(h)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			files[i] = b
		}
		if len(files) == 0 && req.Mode != "expand-compose" && req.Mode != "expand-direnv" {
			fmt.Fprintln(os.Stderr, "no input for mode", req.Mode)
			os.Exit(2)
		}
		b, _ := json.Marshal(run(req, files, dir))
		out.Write(b)
		out.WriteString("\n")
	}
	out.Flush()
}
