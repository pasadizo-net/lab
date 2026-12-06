// Package cmd holds the lab's command tree.
package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/pasadizo-net/lab/internal/cmd/agent"
)

// Execute builds the command tree, runs it with the process's arguments and
// exits with a non-zero code when it fails.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	root := &cli.Command{
		Name:    "lab",
		Usage:   "put Pasadizo behind an emulated Iranian line and measure it",
		Version: versioninfo.Short(),
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "verbose", Aliases: []string{"v"}, Usage: "log every command the lab runs"},
		},
		Before: func(ctx context.Context, c *cli.Command) (context.Context, error) {
			level := slog.LevelInfo
			if c.Bool("verbose") {
				level = slog.LevelDebug
			}

			slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

			return ctx, nil
		},
		Commands: []*cli.Command{runCommand(), compareCommand(), profilesCommand(), scenariosCommand(), agent.Command()},
	}

	err := root.Run(ctx, os.Args)

	stop()

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "lab:", err)
		os.Exit(1)
	}
}
