#!/bin/sh
set -eu
IFS= read -r _message
printf '%s\n' executed > /fixtures/response/marker
