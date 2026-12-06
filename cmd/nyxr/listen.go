package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/matusso/nyxr/internal/capture"
	"github.com/matusso/nyxr/internal/packetio"
)

// runListen stores what live traffic on one interface says about hosts,
// services and network devices. It transmits nothing.
func runListen(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	device := fs.String("interface", "", "network interface")
	duration := fs.Duration("timeout", 5*time.Minute, "listening duration (Ctrl-C stops early)")
	dbFlag := dbFlags{path: fs.String("db", "", "SQLite database")}
	jsonFlag := fs.Bool("json", false, "print the stored passive scan as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *device == "" || *duration <= 0 || fs.NArg() != 0 {
		return errors.New("listen requires --interface and a positive --timeout")
	}
	dbPath, err := dbFlag.resolve()
	if err != nil {
		return err
	}
	store, err := openStore(context.Background(), dbPath)
	if err != nil {
		return err
	}
	defer store.Close()
	src, err := packetio.OpenLive(*device)
	if err != nil {
		return err
	}
	defer src.Close()
	captureCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	captureCtx, cancel := context.WithTimeout(captureCtx, *duration)
	defer cancel()
	buffers := make([][]byte, 32)
	for i := range buffers {
		buffers[i] = make([]byte, 65535)
	}
	n, at := 0, 0
	next := func() (capture.Record, error) {
		for at >= n {
			for i := range buffers {
				buffers[i] = buffers[i][:cap(buffers[i])]
			}
			var err error
			if n, err = src.ReceiveBatch(captureCtx, buffers); err != nil {
				if captureCtx.Err() != nil {
					return capture.Record{}, io.EOF
				}
				return capture.Record{}, err
			}
			at = 0
		}
		at++
		return capture.Record{Data: buffers[at-1], Timestamp: time.Now().UTC()}, nil
	}
	// The store outlives Ctrl-C so the scan is always finished and kept.
	scan, err := store.ImportPassiveFrames(context.Background(), next, *device, "passive-live")
	stats := src.Stats()
	if err != nil {
		return err
	}
	if *jsonFlag {
		return json.NewEncoder(out).Encode(scan)
	}
	_, err = fmt.Fprintf(out, "stored %d passive observations from %d addresses as scan %s (%d frames received, %d dropped)\n",
		scan.Observations, scan.Targets, scan.ID, stats.Received, stats.Dropped)
	return err
}
