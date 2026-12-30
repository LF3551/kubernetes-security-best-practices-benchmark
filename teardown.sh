#!/bin/sh
# Removes everything setup.py created.
kind delete cluster --name sec-bench
kind delete cluster --name sec-bench-nopolicy
docker rm -f sec-bench-registry sec-bench-outside
rm -rf work
