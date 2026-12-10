package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func main() {
	ctx := context.Background()
	next := flag.Bool("next", false, "print next version")
	release := flag.Bool("release", false, "release version")
	flag.Parse()

	getLatestCmd := exec.CommandContext(ctx, "gh", "release", "view", "--json", "tagName", "--jq", ".tagName")
	b, err := getLatestCmd.CombinedOutput()
	if err != nil {
		log.Fatal(err)
	}

	latestRelease := strings.TrimSpace(string(b))

	nextVer, err := nextPatch(latestRelease)
	if err != nil {
		log.Fatal(err)
	}

	if *next {
		fmt.Println(nextVer)
		os.Exit(0)
	}

	if *release {
		// Only push the tag. The goreleaser workflow creates the GitHub release as a
		// draft, uploads the assets, and then publishes it. Releases are immutable, so
		// a release published here would reject goreleaser's asset uploads.
		shaCmd := exec.CommandContext(ctx, "gh", "api", "repos/{owner}/{repo}/commits/HEAD", "--jq", ".sha")
		b, err := shaCmd.CombinedOutput()
		if err != nil {
			log.Fatalf("get default branch commit: %v: %s", err, b)
		}
		sha := strings.TrimSpace(string(b))

		tagCmd := exec.CommandContext(ctx, "gh", "api", "repos/{owner}/{repo}/git/refs", "-f", "ref=refs/tags/"+nextVer, "-f", "sha="+sha)
		if b, err := tagCmd.CombinedOutput(); err != nil {
			log.Fatalf("create tag %s: %v: %s", nextVer, err, b)
		}
		fmt.Printf("Pushed tag %s at %s. The goreleaser workflow will create and publish the release.\n", nextVer, sha)
		os.Exit(0)
	}
}

func nextPatch(tag string) (string, error) {
	version := strings.TrimPrefix(strings.TrimSpace(tag), "v")
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("expected %q to look like vMAJOR.MINOR.PATCH", tag)
	}

	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return "", fmt.Errorf("parse major version: %w", err)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", fmt.Errorf("parse minor version: %w", err)
	}
	patch, err := strconv.Atoi(parts[2])
	if err != nil {
		return "", fmt.Errorf("parse patch version: %w", err)
	}

	return fmt.Sprintf("v%d.%d.%d", major, minor, patch+1), nil
}
