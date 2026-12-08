# CI Integration Guide

## GitHub Actions (Single Artifact Check)

```yaml
name: Android Release Preflight

on:
  pull_request:
  push:
    branches: [main]

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build Release AAB
        run: ./gradlew :app:bundleRelease

      - name: Run playship-doctor
        uses: playship-app/playship-doctor@v0.1.0
        with:
          artifact: app/build/outputs/bundle/release/app-release.aab
          lang: en
          strict: "true"
```

When `--format github` is used (the default in the official Action), `playship-doctor` automatically emits `::error` / `::warning` annotations and writes a Markdown summary table to `$GITHUB_STEP_SUMMARY`.

## GitHub Actions (`diff` Mode Against Previous Release)

```yaml
      - name: Run playship-doctor diff
        uses: playship-app/playship-doctor@v0.1.0
        with:
          before: releases/prev-release.aab
          artifact: app/build/outputs/bundle/release/app-release.aab
          strict: "true"
```

## GitLab CI

```yaml
play_preflight:
  stage: test
  script:
    - playship-doctor check app/build/outputs/bundle/release/app-release.aab --strict
```

## Local Post-Build Check (Shell / Makefile)

```bash
./gradlew :app:bundleRelease && \
  playship-doctor check app/build/outputs/bundle/release/app-release.aab --strict
```
