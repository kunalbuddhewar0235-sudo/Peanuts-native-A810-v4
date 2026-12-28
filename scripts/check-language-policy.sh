#!/usr/bin/env bash
set -euo pipefail

if find . -type f \( -name '*.cc' -o -name '*.cpp' -o -name '*.cxx' -o -name '*.hpp' -o -name '*.hxx' -o -name '*.kt' -o -name '*.kts' -o -name '*.java' -o -name 'CMakeLists.txt' -o -name '*.cmake' \) -not -path './.git/*' -print -quit | grep -q .; then
  echo 'Forbidden non-Rust implementation/build source detected.' >&2
  exit 1
fi

echo 'Language policy check passed.'
