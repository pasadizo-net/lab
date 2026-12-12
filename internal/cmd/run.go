package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/pasadizo-net/lab/configs"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
	"github.com/pasadizo-net/lab/internal/infra/runner"
	"github.com/pasadizo-net/lab/internal/infra/sandbox"
)

func runCommand() *cli.Command {
	return &cli.Command{
		Name:  "run",
		Usage: "run scenarios under one or more profiles, in a sandbox of namespaces",
		Description: "The lab re-executes itself in new user, network, mount and PID namespaces " +
			"and builds its topology there; nothing on the host changes.",
		Flags: []cli.Flag{
			&cli.StringSliceFlag{
				Name: "profile", Aliases: []string{"p"}, Value: []string{"zitel"},
				Usage: "built-in profile (repeat for several; see `lab profiles`)",
			},
			&cli.StringSliceFlag{Name: "profile-file", Usage: "profile TOML file; it may extend a built-in profile"},
			&cli.StringSliceFlag{
				Name: "scenario", Aliases: []string{"s"}, Value: []string{"direct", "hy2-gecko", "anytls-ech"},
				Usage: "scenario (repeat for several; see `lab scenarios`)",
			},
			&cli.StringFlag{Name: "pasadizo", Value: "pasadizo", Usage: "the Pasadizo binary"},
			&cli.StringFlag{Name: "gost", Usage: "the gost v3 binary, for the gost-icmp scenario"},
			&cli.StringFlag{Name: "out", Aliases: []string{"o"}, Value: "runs", Usage: "directory for the reports"},
			&cli.StringFlag{Name: "house", Usage: "the house's client config, rewritten at run time (house scenario)"},
			&cli.StringFlag{Name: "house-outbound", Usage: "send the probe to this outbound or group of the house config"},
			&cli.BoolFlag{Name: "root", Usage: "run as real root without a user namespace"},
		},
		Action: run,
	}
}

func run(ctx context.Context, c *cli.Command) error {
	mode := sandbox.User
	if c.Bool("root") {
		mode = sandbox.Root
	}

	if !sandbox.Inside() {
		code, err := sandbox.Enter(ctx, mode, os.Args[1:])
		if err != nil {
			return err //nolint:wrapcheck // sandbox names itself
		}

		if code != 0 {
			return cli.Exit("", code) //nolint:wrapcheck // the exit code is the message
		}

		return nil
	}

	err := sandbox.Prepare()
	if err != nil {
		return err //nolint:wrapcheck // sandbox names itself
	}

	opts, err := options(c, mode)
	if err != nil {
		return err
	}

	dirs, err := runner.Run(ctx, opts)

	for _, d := range dirs {
		_, _ = fmt.Fprintln(c.Root().Writer, filepath.Join(d, "report.md"))
	}

	return err //nolint:wrapcheck // runner names itself
}

func options(c *cli.Command, mode sandbox.Mode) (runner.Options, error) {
	opts := runner.Options{
		Profiles: nil, Scenarios: nil, Pasadizo: c.String("pasadizo"), Gost: c.String("gost"), Out: c.String("out"),
		House: c.String("house"), HouseOutbound: c.String("house-outbound"), Mode: mode, Version: versioninfo.Short(),
	}

	profiles, files, scenarios := c.StringSlice("profile"), c.StringSlice("profile-file"), c.StringSlice("scenario")
	errs := make([]error, 0, len(profiles)+len(files)+len(scenarios))

	for _, name := range profiles {
		p, err := profile.Load(name, builtinProfile)
		errs = append(errs, err)
		opts.Profiles = append(opts.Profiles, p)
	}

	for _, path := range files {
		p, err := profile.Load(path, fileProfile(path))
		errs = append(errs, err)
		// The report's directory is named after the profile: use the file's
		// name, not its path.
		p.Name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		opts.Profiles = append(opts.Profiles, p)
	}

	for _, name := range scenarios {
		s, err := scenario.Find(name)
		errs = append(errs, err)
		opts.Scenarios = append(opts.Scenarios, s)
	}

	return opts, errors.Join(errs...)
}

// builtinProfile reads a profile embedded in the binary.
func builtinProfile(name string) ([]byte, error) {
	b, err := configs.FS.ReadFile("profiles/" + name + ".toml")
	if err != nil {
		return nil, fmt.Errorf("no built-in profile %q (see `lab profiles`): %w", name, err)
	}

	return b, nil
}

// fileProfile reads the profile at path; the profiles it extends are the
// built-in ones.
func fileProfile(path string) profile.Source {
	return func(name string) ([]byte, error) {
		if name != path {
			return builtinProfile(name)
		}

		b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
		if err != nil {
			return nil, fmt.Errorf("profile file: %w", err)
		}

		return b, nil
	}
}
