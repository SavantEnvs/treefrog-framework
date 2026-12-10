#!/usr/bin/env bash
# mayhem/build.sh — builds TreeFrog's libFuzzer harnesses and its QtTest suite.
#
# 1) libtreefrog (src/corelib.pro) as a STATIC lib with $SANITIZER_FLAGS + SanCov, out of tree in
#    mayhem/build/fuzz-lib (gitignored), then each mayhem/harnesses/fuzz_*.cpp linked against it
#    twice: libFuzzer binary + -standalone reproducer, both in /mayhem/mayhem/out.
# 2) libtreefrog with the project's NORMAL flags, in tree (as upstream builds it: src/), plus the
#    upstream unit tests in src/test/<name>/ that need no external service; mayhem/test.sh runs them.
# Dependencies (Qt6, lz4, libmongoc, liburing, glog) come from apt in the image; nothing is fetched.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"
QMAKE=qmake6
QTMODS="Qt6Core Qt6Network Qt6Sql Qt6Xml Qt6Qml"
OUT="$SRC/mayhem/out"
FUZZLIB="$SRC/mayhem/build/fuzz-lib"
mkdir -p "$OUT" "$FUZZLIB"

# The library is instrumented for coverage only when building with libFuzzer.
COV_FLAGS=""
case "$LIB_FUZZING_ENGINE" in *fuzzer*) COV_FLAGS="-fsanitize=fuzzer-no-link" ;; esac
LIB_FLAGS="$SANITIZER_FLAGS $COV_FLAGS $DEBUG_FLAGS"

# --- 1) sanitized static libtreefrog ------------------------------------------------------------
# -after so corelib.pro's own "CONFIG += shared" and precompiled header are overridden. Release
# config (as upstream) defines TF_NO_DEBUG; our flags come after its -O2 so -gdwarf-3 wins.
(
  cd "$FUZZLIB"
  "$QMAKE" "$SRC/src/corelib.pro" -spec linux-clang \
      "QMAKE_CC=$CC" "QMAKE_CXX=$CXX" "QMAKE_LINK=$CXX" \
      "QMAKE_CFLAGS+=$LIB_FLAGS" "QMAKE_CXXFLAGS+=$LIB_FLAGS" \
      CONFIG+=release enable_shared_mongoc=1 enable_shared_lz4=1 \
      -after "CONFIG-=shared" "CONFIG+=staticlib" "CONFIG-=precompile_header"
  make -j"$MAYHEM_JOBS"
)
LIBTF="$FUZZLIB/libtreefrog.a"
test -f "$LIBTF"

# shellcheck disable=SC2086
QT_CFLAGS="$(pkg-config --cflags $QTMODS)"
# shellcheck disable=SC2086
DEP_LIBS="$(pkg-config --libs $QTMODS liblz4 libmongoc-1.0 liburing) -lrt -lpthread"

"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZLIB/standalone_main.o"
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$FUZZLIB/lsan_off.o"

# tmake's view compiler (tools/tmake) is not part of libtreefrog: compile its parser/converter
# sources, instrumented like the library, for the fuzz_tmake_view harness.
TMAKE_OBJS=""
for s in erbparser erbconverter otmparser otamaconverter viewconverter; do
  "$CXX" -std=c++20 -fPIC $LIB_FLAGS -DTF_NO_DEBUG -DQT_NO_DEBUG -DQT_USE_QSTRINGBUILDER \
      -I"$SRC/include" -I"$SRC/src" $QT_CFLAGS -c "$SRC/tools/tmake/$s.cpp" -o "$FUZZLIB/tmake_$s.o"
  TMAKE_OBJS="$TMAKE_OBJS $FUZZLIB/tmake_$s.o"
done

for h in "$SRC"/mayhem/harnesses/fuzz_*.cpp; do
  name="$(basename "$h" .cpp)"
  extra=""
  [ "$name" = fuzz_tmake_view ] && extra="$TMAKE_OBJS"
  "$CXX" -std=c++20 -fPIC $SANITIZER_FLAGS $DEBUG_FLAGS -DTF_NO_DEBUG -DQT_NO_DEBUG -DQT_USE_QSTRINGBUILDER \
      -I"$SRC/include" -I"$SRC/src" -I"$SRC/tools/tmake" $QT_CFLAGS -c "$h" -o "$FUZZLIB/$name.o"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FUZZLIB/$name.o" $extra "$FUZZLIB/lsan_off.o" \
      "$LIBTF" $DEP_LIBS -o "$OUT/$name"
  "$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS "$FUZZLIB/standalone_main.o" "$FUZZLIB/$name.o" $extra "$FUZZLIB/lsan_off.o" \
      "$LIBTF" $DEP_LIBS -o "$OUT/$name-standalone"
done

# --- 2) normal-flags shared libtreefrog + upstream unit tests -----------------------------------
# In tree, as upstream's configure + make does it (objects, Makefiles, .so are all gitignored).
(
  cd "$SRC/src"
  env -u CFLAGS -u CXXFLAGS -u LDFLAGS "$QMAKE" corelib.pro -spec linux-clang \
      "QMAKE_CC=$CC" "QMAKE_CXX=$CXX" "QMAKE_LINK=$CXX" \
      "QMAKE_CXXFLAGS+=$COVERAGE_FLAGS" "QMAKE_LFLAGS+=$COVERAGE_FLAGS" \
      CONFIG+=release enable_shared_mongoc=1 enable_shared_lz4=1 -after "CONFIG-=precompile_header"
  make -j"$MAYHEM_JOBS"
)
for t in $(cat "$SRC/mayhem/unit-tests.txt"); do
  (
    cd "$SRC/src/test/$t"
    "$QMAKE" "$t.pro" -spec linux-clang "QMAKE_CC=$CC" "QMAKE_CXX=$CXX" "QMAKE_LINK=$CXX" \
        "QMAKE_CXXFLAGS+=$COVERAGE_FLAGS" "QMAKE_LFLAGS+=$COVERAGE_FLAGS" CONFIG+=release
    make -j"$MAYHEM_JOBS"
  )
done
echo "build.sh: done"
