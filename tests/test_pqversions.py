"""What `pah pqc` says about versions that are too old for a post-quantum key agreement, and what it leaves alone because nobody can tell."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pah import pqc  # noqa: E402
from pah.pqversions import image, outdated, reads  # noqa: E402


class Images(unittest.TestCase):
    OLD = {"golang:1.23": "Go 1.23", "golang:1.22.5-alpine": "Go 1.22", "node:20": "Node.js 20", "node:20.19.1-slim": "Node.js 20", "node:22.11": "22.11 is older than 22.20", "node:24.4.0": "24.4 is older than 24.5",
           "node:23": "never got", "caddy:2.9": "Caddy 2.9", "traefik:v3.4.1": "Traefik 3.4.1", "traefik:2.10": "Traefik 2.10", "debian:12": "Debian 12", "debian:bookworm-slim": "Debian 12", "ubuntu:24.04": "Ubuntu 24.04", "ubuntu:22.04": "Ubuntu 22.04",
           "ubuntu:noble": "Ubuntu 24.04", "alpine:3.21": "Alpine 3.21", "python:3.12-slim-bookworm": "Debian 12", "python:3.12-alpine3.20": "Alpine 3.20", "nginx:1.26": "nginx",
           "mcr.microsoft.com/dotnet/aspnet:10.0": "Ubuntu 24.04", "docker.io/library/golang:1.21": "Go 1.21", "registry.example:5000/node:18": "Node.js 18"}
    NOT_KNOWN_OR_FINE = ("golang:1.24", "golang:1.25-alpine", "golang", "golang:latest", "node:22", "node:22.20", "node:24", "node:24.5", "node:26", "node:lts", "node:${NODE_VERSION}", "caddy:2", "caddy:2.10", "traefik:v3", "traefik:v3.4.2",
                         "traefik:v3.5", "traefik:2.11.26", "debian:13", "debian:trixie-slim", "debian:stable", "ubuntu:26.04", "ubuntu:latest", "alpine:3.22", "alpine:3", "alpine", "python:3.13", "scratch", "gcr.io/distroless/static", "nginx:1.29",
                         "redis:7", "acme/debianish:9", "node@sha256:" + "a" * 64)

    def test_too_old(self):
        for name, said in self.OLD.items():
            with self.subTest(name):
                self.assertIn(said, image(name) or "")

    def test_left_alone(self):
        for name in self.NOT_KNOWN_OR_FINE:
            with self.subTest(name):
                self.assertIsNone(image(name))


class Files(unittest.TestCase):
    def says(self, rel: str, text: str) -> list[str]:
        return [why for _, why in outdated(text, rel)]

    def test_the_stage_that_runs(self):
        self.assertEqual(self.says("Dockerfile", "FROM node:18 AS build\nRUN npm ci\nFROM node:24\nCOPY --from=build /a /a\n"), [])
        self.assertEqual(len(self.says("Dockerfile", "FROM node:24 AS build\nFROM node:18\n")), 1)
        self.assertEqual(len(self.says("Dockerfile", "FROM debian:12 AS base\nFROM node:24 AS build\nFROM base\n")), 1)
        self.assertEqual(self.says("Dockerfile", "FROM golang:1.22 AS build\nFROM scratch\n"), ["Go 1.22 is older than 1.24"])  # a Go program carries its own TLS
        self.assertEqual(self.says("Dockerfile", "FROM a AS a\n"), [])  # a stage that names itself

    def test_the_others(self):
        self.assertEqual(len(self.says("compose.yml", "services:\n  web:\n    image: \"caddy:2.8\"\n  db:\n    image: postgres:17\n")), 1)
        self.assertEqual(len(self.says("go.mod", "module a\n\ngo 1.22.3\n")), 1)
        self.assertEqual(self.says("go.mod", "module a\n\ngo 1.24.0\n"), [])
        self.assertEqual(len(self.says("go.mod", "module a\n\ngo 1.25\n\ngodebug tlsmlkem=0\n")), 1)
        self.assertEqual(len(self.says(".nvmrc", "v20.11.0\n")), 1)
        self.assertEqual(self.says(".nvmrc", "22\n"), [])
        self.assertEqual(self.says(".nvmrc", "lts/iron\n"), [])
        self.assertEqual(len(self.says(".tool-versions", "python 3.12.1\nnodejs 18.2.0\n")), 1)
        self.assertEqual(self.says(".tool-versions", "python 3.12.1\n"), [])
        self.assertEqual(len(self.says("Cargo.lock", "[[package]]\nname = \"rustls\"\nversion = \"0.23.26\"\n")), 1)
        self.assertEqual(self.says("Cargo.lock", "[[package]]\nname = \"rustls\"\nversion = \"0.23.27\"\n"), [])
        self.assertEqual(self.says("notes.md", "FROM node:18\n"), [])

    def test_files_from_windows(self):
        for rel, text in (("Dockerfile", "FROM node:18\n"), ("go.mod", "module a\n\ngo 1.22\n"), (".nvmrc", "18\n"), ("compose.yml", "services:\n  a:\n    image: node:18\n"),
                          ("Cargo.lock", "name = \"rustls\"\nversion = \"0.23.1\"\n")):
            with self.subTest(rel):
                self.assertEqual(self.says(rel, text.replace("\n", "\r\n")), self.says(rel, text))
                self.assertEqual(len(self.says(rel, text)), 1)

    def test_which_files(self):
        for name in ("Dockerfile", "Dockerfile.dev", "api.dockerfile", "Containerfile", "go.mod", ".nvmrc", "Cargo.lock"):
            self.assertTrue(reads(name), name)
        for name in ("package.json", "README.md", "docker.md"):
            self.assertFalse(reads(name), name)

    def test_in_the_command(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "Dockerfile").write_text("# FROM node:16\nFROM node:18\n", encoding="utf-8")
            Path(folder, "go.mod").write_text("module a\n\ngo 1.24\n", encoding="utf-8")
            text = pqc.render(pqc.inventory(folder))
            self.assertIn("Node.js 18", text)
            self.assertNotIn("Node.js 16", text)


if __name__ == "__main__":
    unittest.main()
