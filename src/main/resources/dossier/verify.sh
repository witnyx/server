#!/bin/sh
# verify.sh: checks one dossier of the Witnyx evidence record (layout v1).
#
# Usage: sh verify.sh [-t TRUSTFILE] [FOLDER]
#   FOLDER defaults to the folder that holds this script.
#   TRUSTFILE is your own PEM file of the timestamp provider's root certificates, obtained independently of the
#   dossier (for a qualified provider, from the EU trusted list). Without it, the timestamp tokens are checked only
#   against the certificates the dossier ships, which anyone could have made.
#
# Needs a POSIX shell, OpenSSL 3.0 or later, and the POSIX tools awk, cat, cut, find, grep, mkdir, rm, sed, sort,
# tr and xargs. It only reads the dossier, writes only to a temporary folder that it removes, and uses no network.
#
# It prints one line per check: "ok: ..." when the check passed, "FAILED: ..." when it did not, and "note: ..."
# for facts that are not failures, such as certificate fingerprints to compare with the provider's, which anchor
# first timestamps which entries, with the times the entries were recorded, and an entry recorded before the entry
# before it.
# Exit status, the first that applies:
#   1  a check failed ("dossier NOT verified")
#   2  a tool is missing, the arguments are wrong, or the folder is not a dossier (checked before anything else)
#   3  every check passed, but without -t the tokens were checked only against certificates the dossier ships
#   4  every check passed with -t, but some entries are not yet timestamped, or the dossier holds no anchor
#   0  every check passed with -t, and every entry before the export entry is timestamped ("entries timestamped")
# A hash chain alone proves nothing, since anyone can compute one: only an anchor whose token verified ties an
# entry to a time. So an entry counts as timestamped only when it links to a leaf of such an anchor. An anchor shows
# that its entries existed no later than its gen-time, not who wrote them, and whoever holds a dossier can have
# rewritten entries timestamped later: for each entry the dossier cites, compare its recorded time with the time of
# the anchor that first timestamps it (README-verify.md says how). The export entry, the last one, is never
# timestamped in its own dossier, so neither are the files that only it binds through SHA256SUMS, nor the provider
# and qualified lines of anchor.txt.
#
# Every format it reads is plain text or a standard format (SHA-256, RFC 8785 JSON, RFC 9162 Merkle proofs,
# RFC 3161 tokens, PEM certificates). README-verify.md explains each check, so you can repeat any of them with your
# own tools.

LC_ALL=C
export LC_ALL
umask 077

say() {
    printf '%s\n' "$1"
}

usage() {
    say 'usage: sh verify.sh [-t TRUSTFILE] [FOLDER]'
    exit 2
}

for tool in openssl awk cat cut find grep mkdir rm sed sort tr xargs; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        say "cannot verify: the tool $tool is not installed"
        exit 2
    fi
done
case $(openssl version 2>/dev/null) in
    'OpenSSL '[3-9].* | 'OpenSSL '[1-9][0-9]*) ;;
    *)
        say 'cannot verify: OpenSSL 3.0 or later is needed'
        exit 2
        ;;
esac

trustfile=
given=0
while getopts ':t:' option; do
    case $option in
        t)
            trustfile=$OPTARG
            given=1
            ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
if [ $# -gt 1 ]; then
    usage
fi
if [ $# -eq 1 ]; then
    folder=$1
else
    case $0 in
        */*) folder=${0%/*} ;;
        *) folder=. ;;
    esac
    if [ -z "$folder" ]; then
        folder=/
    fi
fi
case $folder in
    -*) folder=./$folder ;;
esac
if [ "$given" -eq 1 ]; then
    case $trustfile in
        /*) ;;
        *) trustfile=$(pwd)/$trustfile ;;
    esac
    if [ ! -f "$trustfile" ] || [ ! -r "$trustfile" ]; then
        say 'cannot verify: the trust file given with -t cannot be read'
        exit 2
    fi
    if ! openssl x509 -in "$trustfile" -noout < /dev/null > /dev/null 2>&1; then
        say 'cannot verify: the trust file given with -t holds no PEM certificate'
        exit 2
    fi
fi
tmp=${TMPDIR:-/tmp}
case $tmp in
    /*) ;;
    *) tmp=$(pwd)/$tmp ;;
esac
if ! cd "$folder" 2>/dev/null; then
    say 'cannot verify: the dossier folder cannot be opened'
    exit 2
fi
for required in SHA256SUMS evidence/entries.jsonl dossier.json; do
    if [ ! -f "$required" ]; then
        say "cannot verify: $required is missing, so this folder is not a dossier"
        exit 2
    fi
done

attempt=0
while :; do
    work=$tmp/verify-dossier.$$.$attempt
    if mkdir -m 700 "$work" 2>/dev/null; then
        break
    fi
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 100 ]; then
        say 'cannot verify: no temporary folder can be made (set TMPDIR to a writable folder)'
        exit 2
    fi
done
trap 'rm -rf "$work"' EXIT
trap 'exit 2' HUP INT TERM
VERIFY_WORK=$work
export VERIFY_WORK
mkdir "$work/entries" "$work/system"
: > "$work/report"
: > "$work/tenant.leaves"
: > "$work/system.leaves"
: > "$work/untimed"
: > "$work/firsts"

# Prints a check's line and keeps it for the verdict.
line() {
    printf '%s\n' "$1"
    printf '%s\n' "$1" >> "$work/report"
}

# Prints the lines an awk check wrote to $work/part; a check that could not run is a failure.
part() {
    if [ "$1" -ne 0 ]; then
        printf 'FAILED: %s could not be checked\n' "$2" >> "$work/part"
    fi
    cat "$work/part"
    cat "$work/part" >> "$work/report"
}

# The SHA-256 that $work/hashes holds for a path of the folder, or nothing.
hash_of() {
    awk -v path="$1" '$2 == path { print $1; exit }' "$work/hashes"
}

# A printf format of octal escapes that writes the bytes a hex string spells.
octal() {
    printf '%s\n' "$1" | awk '{
        digits = "0123456789abcdef"
        format = ""
        for (i = 1; i < length($0); i += 2) {
            value = (index(digits, substr($0, i, 1)) - 1) * 16 + index(digits, substr($0, i + 1, 1)) - 1
            format = format sprintf("\\%03o", value)
        }
        printf "%s", format
    }'
}

# The SHA-256, as hex, of the bytes a hex string spells.
sha_of_hex() {
    printf "$(octal "$1")" | openssl dgst -sha256 -r | cut -c1-64
}

# Prints a note with the SHA-256 fingerprint and the subject of the certificate in the PEM file $1, labelled $2.
# The subject comes from the certificate, so anything outside printable ASCII is shown as "?".
describe_certificate() {
    d_text=$(openssl x509 -in "$1" -noout -fingerprint -sha256 -subject -nameopt RFC2253 < /dev/null 2>/dev/null)
    d_fingerprint=$(printf '%s\n' "$d_text" | sed -n 's/^[Ss][Hh][Aa]256 [Ff]ingerprint=//p')
    d_subject=$(printf '%s\n' "$d_text" | sed -n 's/^subject=//p' | awk '{ gsub(/[^ -~]/, "?"); printf "%s", $0 }')
    if [ -n "$d_fingerprint" ]; then
        line "note: $2: SHA-256 fingerprint $d_fingerprint, subject $d_subject"
    else
        line "note: $2 cannot be read as a certificate"
    fi
}

# Splits the PEM file $1 into one file per certificate and describes each, labelled "$2 <n>".
describe_pem() {
    rm -f "$work"/certificate.*
    d_count=$(awk '
        /^-----BEGIN CERTIFICATE-----/ { count++; file = ENVIRON["VERIFY_WORK"] "/certificate." count; inside = 1 }
        inside { print > file }
        /^-----END CERTIFICATE-----/ { if (inside) close(file); inside = 0 }
        END { print count + 0 }' "$1")
    d_index=1
    while [ "$d_index" -le "$d_count" ]; do
        describe_certificate "$work/certificate.$d_index" "$2 $d_index"
        d_index=$((d_index + 1))
    done
    if [ "$d_count" -eq 0 ]; then
        line "note: $2: none could be read"
    fi
}

# Describes the certificate that signed the token $1; when the signer cannot be found (the signature does not
# verify), describes every certificate the token carries instead.
describe_signer() {
    rm -f "$work/signer.pem" "$work/carried.pem"
    if openssl cms -verify -noverify -binary -inform DER -in "$1" -signer "$work/signer.pem" -out /dev/null \
        < /dev/null > /dev/null 2>&1 && [ -s "$work/signer.pem" ]; then
        describe_certificate "$work/signer.pem" "$2: token signer"
    elif openssl pkcs7 -inform DER -in "$1" -print_certs -out "$work/carried.pem" < /dev/null > /dev/null 2>&1; then
        describe_pem "$work/carried.pem" "$2: the token's signer cannot be identified; certificate carried by the token"
    else
        line "note: $2: token.tsr carries no readable certificate"
    fi
}

# RFC 9162 section 2.1.3.2: whether the proof (arguments 5 on) leads from the leaf whose data is the entry hash $1,
# at index $2 of a tree of $3 leaves, to the root $4. Leaf hash: SHA-256(0x00 || data); node: SHA-256(0x01 || l || r).
proves() {
    p_r=$(sha_of_hex "00$1")
    p_fn=$2
    p_sn=$(($3 - 1))
    p_root=$4
    shift 4
    if [ "$p_fn" -gt "$p_sn" ]; then
        return 1
    fi
    for p_p in "$@"; do
        if [ "$p_sn" -eq 0 ]; then
            return 1
        fi
        if [ $((p_fn % 2)) -eq 1 ] || [ "$p_fn" -eq "$p_sn" ]; then
            p_r=$(sha_of_hex "01$p_p$p_r")
            while [ "$p_fn" -ne 0 ] && [ $((p_fn % 2)) -eq 0 ]; do
                p_fn=$((p_fn / 2))
                p_sn=$((p_sn / 2))
            done
        else
            p_r=$(sha_of_hex "01$p_r$p_p")
        fi
        p_fn=$((p_fn / 2))
        p_sn=$((p_sn / 2))
    done
    [ "$p_sn" -eq 0 ] && [ "$p_r" = "$p_root" ]
}

# Splits a .jsonl file into one file per line, without its newline, and hashes them with one openssl call.
# Writes "<line number> <sha256>" to $2.hashes.
hash_lines() {
    awk -v dir="$2" '{
        file = sprintf("%s/%09d", ENVIRON["VERIFY_WORK"] "/" dir, NR)
        printf "%s", $0 > file
        close(file)
    }' "$1"
    : > "$work/$2.hashes"
    if [ -s "$1" ]; then
        (cd "$work/$2" && find . -type f | sort | xargs openssl dgst -sha256 -r 2>/dev/null) |
            awk '{ print substr($0, index($0, "*./") + 3) + 0, substr($0, 1, 64) }' > "$work/$2.hashes"
    fi
}

# Copies the .jsonl file $1 to $work/$2.text with each byte below 0x20 but the line feed written as "?", and
# succeeds when the copy has the file's SHA-256, so the file held no such byte. RFC 8785 never writes one, and some
# awks end a line at a NUL byte, which would hide the bytes after it from hash_lines and parse(). The checks read
# the copy, in which a line that held such a byte hashes as no genuine line does, whatever the awk.
plain_copy() {
    tr '\000-\011\013-\037' '[?*]' < "$1" > "$work/$2.text" 2>/dev/null
    c_file=$(openssl dgst -sha256 -r < "$1" 2>/dev/null | cut -c1-64)
    c_copy=$(openssl dgst -sha256 -r < "$work/$2.text" 2>/dev/null | cut -c1-64)
    [ -n "$c_file" ] && [ "$c_file" = "$c_copy" ]
}

# Reads a canonical evidence entry line by position (layout v1, "Canonical entry lines"). Shared by the checks of
# evidence/entries.jsonl and evidence/system.jsonl.
PARSE='
function parse(s,    rest, i, head, parts, tail, fields, item, t, q) {
    E_actor = E_chain = E_prev = E_recorded = E_seq = E_subject = E_tenant = E_type = ""
    E_arts = 0
    if (substr(s, 1, 10) != "{\"actor\":\"") return 0
    rest = substr(s, 11)
    i = index(rest, "\",\"artefacts\":[")
    if (i < 2) return 0
    E_actor = substr(rest, 1, i - 1)
    if (E_actor !~ /^(system|user:[a-z0-9][a-z0-9-]*)$/) return 0
    rest = substr(rest, i + 15)
    i = index(rest, "],\"chain\":")
    if (i == 0) return 0
    item = substr(rest, 1, i - 1)
    rest = substr(rest, i + 1)
    while (item != "") {
        if (!match(item, /^[{]"name":"[a-z0-9_.-]+","sha256":"[0-9a-f]+"[}]/)) return 0
        E_arts++
        t = substr(item, 10, RLENGTH - 11)
        q = index(t, "\"")
        E_art_name[E_arts] = substr(t, 1, q - 1)
        E_art_sha[E_arts] = substr(t, q + 12)
        if (length(E_art_sha[E_arts]) != 64) return 0
        item = substr(item, RLENGTH + 1)
        if (item != "") {
            if (substr(item, 1, 1) != "," || length(item) == 1) return 0
            item = substr(item, 2)
        }
    }
    # recordedAt only in the fixed form uuuu-MM-ddTHH:mm:ss.SSSZ, so that string order is time order (written
    # without {n}, which older awks do not know).
    if (!match(rest, /^,"chain":[0-9]+,"prev":"[0-9a-f]+","recordedAt":"[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.][0-9][0-9][0-9]Z","seq":[0-9]+,"subject":/)) return 0
    head = substr(rest, 2, RLENGTH - 1)
    rest = substr(rest, RLENGTH + 1)
    split(head, parts, ",")
    E_chain = substr(parts[1], 9)
    E_prev = substr(parts[2], 9, length(parts[2]) - 9)
    E_recorded = substr(parts[3], 15, length(parts[3]) - 15)
    E_seq = substr(parts[4], 7)
    if (length(E_prev) != 64) return 0
    # At most 15 digits, which the numbers of awk hold exactly: from 2^53 on, s + 1 == s, so a loop would stall.
    if (length(E_chain) > 15 || length(E_seq) > 15) return 0
    if (!match(rest, /,"tenant":(null|"[0-9a-f-]+"),"type":"[a-z_]+","v":1[}]$/)) return 0
    E_subject = substr(rest, 1, RSTART - 1)
    tail = substr(rest, RSTART + 1)
    if (E_subject !~ /^[{].*[}]$/) return 0
    split(tail, fields, ",")
    E_tenant = substr(fields[1], 10)
    if (E_tenant != "null") E_tenant = substr(E_tenant, 2, length(E_tenant) - 2)
    E_type = substr(fields[2], 9, length(fields[2]) - 9)
    return 1
}
function range(a, b) {
    return a == b ? "entry " a : "entries " a " to " b
}
function untimed(a, b) {
    return a == b ? "entry " a " was" : "entries " a " to " b " were"
}
# Widens span_low and span_high to the time entry s was recorded. Every recordedAt has the fixed form, so string
# order is time order.
function span(s,    t) {
    t = recorded[s] ""
    if (span_low == "" || t < span_low) span_low = t
    if (span_high == "" || t > span_high) span_high = t
}
# The note that anchor id, at gen-time at, is the first in this dossier to timestamp the entries a to b of a chain,
# with the earliest and the latest time any of them holds, so that an anchor made long after an entry shows; an
# entry without a time ("?") is neither. It looks at the seqs a to b, or at the seqs_held entries read when they
# are fewer: in a chain that failed check 2 or 3, seqs can be far apart.
function first(chain, a, b, id, at,    s, times) {
    span_low = span_high = ""
    if (b - a < seqs_held) {
        for (s = a; s <= b; s++) if (s in recorded) span(s)
    } else {
        for (s in recorded) if (s + 0 >= a && s + 0 <= b) span(s)
    }
    if (span_low == "") times = "?"
    else if (a == b) times = span_low
    else times = "between " span_low " and " span_high
    return "note: " chain " chain: " range(a, b) ", recorded " times ", first timestamped in this dossier by anchor " id " at " at "\n"
}
# The note that entry s was recorded before the entry before it (s - 1, of the same chain or run), or "" when it was
# not, or when either time is missing. A host clock stepped back can do this in a genuine record.
function backwards(chain, s,    p) {
    p = s - 1
    if (!(s in recorded) || !(p in recorded) || recorded[s] "" >= recorded[p] "") return ""
    return "note: " chain " chain: entry " s " was recorded at " recorded[s] ", before entry " p " (" recorded[p] ")\n"
}
'

# Converts a date and time to seconds since 1970-01-01T00:00:00Z, in awk.
EPOCH='
function epoch(y, mo, d, h, mi, s,    days, cum) {
    y += 0
    mo += 0
    split("0 31 59 90 120 151 181 212 243 273 304 334", cum, " ")
    days = (y - 1970) * 365 + int((y - 1) / 4) - int((y - 1) / 100) + int((y - 1) / 400) - 477
    days = days + cum[mo] + d - 1
    if (mo > 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) days++
    return ((days * 24 + h) * 60 + mi) * 60 + s
}
'

# The other files that layout v1 always holds, even when empty: a dossier without one fails.
for required in README-verify.md verify.sh dossier.pdf evidence/system.jsonl ledger/citations.txt; do
    if [ ! -f "$required" ]; then
        line "FAILED: $required is missing"
    fi
done

# Hash every file of the folder once. Names outside [A-Za-z0-9._/-] are never hashed; check 1 reports them. An
# entry whose name holds a newline is listed as one name, with "?" for each newline, and nothing inside it is
# listed, so that no name is split into two; should awk fail there, "?" stands for them. A folder that find cannot
# read (one of mode 000, say) hides what it holds, so any find that fails is a failure; its own messages are not
# shown. The status of the find inside the pipe is kept in a file, since the pipe's status is sort's.
newline='
'
if ! find . -name "*$newline*" -prune -print > "$work/newlines" 2> /dev/null; then
    : > "$work/unread"
fi
{
    if ! find . -name "*$newline*" -prune -o -type f -print 2> /dev/null; then
        : > "$work/unread"
    fi
    if [ -s "$work/newlines" ]; then
        awk '
            NR > 1 && substr($0, 1, 2) != "./" { name = name "?" $0; next }
            NR > 1 { print name }
            { name = $0 }
            END { if (NR) print name }' "$work/newlines" || say './?'
    fi
} | sort > "$work/found"
if ! find . -name "*$newline*" -prune -o ! -type d ! -type f -print > "$work/odd.found" 2> /dev/null; then
    : > "$work/unread"
fi
sort "$work/odd.found" > "$work/odd"
if [ -f "$work/unread" ]; then
    line 'FAILED: the folder could not be read in full'
fi
grep -x '\./[A-Za-z0-9._/-]*' "$work/found" > "$work/safe"
: > "$work/hashes"
if [ -s "$work/safe" ]; then
    xargs openssl dgst -sha256 -r < "$work/safe" 2>/dev/null |
        awk '{ print substr($0, 1, 64), substr($0, index($0, "*./") + 3) }' > "$work/hashes"
fi
sums_sha=$(hash_of SHA256SUMS)

# 1. SHA256SUMS lists every file but itself and evidence/entries.jsonl, each with its SHA-256.
awk '
function safe(p) {
    return p ~ "^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$" && p !~ /[.][.]/ && p !~ "(^|/)[.](/|$)"
}
function shown(p) {
    gsub("[^A-Za-z0-9._/-]", "?", p)
    return p
}
FILENAME == ARGV[1] { sha[$2] = $1; next }
FILENAME == ARGV[2] {
    p = substr($0, 3)
    if (p != "SHA256SUMS" && p != "evidence/entries.jsonl") found[++files] = p
    next
}
FILENAME == ARGV[3] { print "FAILED: " shown(substr($0, 3)) " is neither a file nor a folder"; bad++; next }
{
    p = substr($0, 67)
    if (length($0) < 67 || substr($0, 1, 64) !~ /^[0-9a-f]+$/ || substr($0, 65, 2) != "  " || !safe(p)) {
        print "FAILED: SHA256SUMS line " FNR " is not \"<sha256>  <path>\" with a safe path"
        bad++
    } else if (p == "SHA256SUMS" || p == "evidence/entries.jsonl") {
        print "FAILED: SHA256SUMS lists " p ", which it must not"
        bad++
    } else if (p in listed) {
        print "FAILED: SHA256SUMS lists " p " twice"
        bad++
    } else {
        listed[p] = 1
        count++
        if (!(p in sha)) {
            print "FAILED: " p " is listed in SHA256SUMS but missing"
            bad++
        } else if (sha[p] != substr($0, 1, 64)) {
            print "FAILED: " p " does not match its line in SHA256SUMS"
            bad++
        }
    }
}
END {
    for (i = 1; i <= files; i++) {
        if (!(found[i] in listed)) {
            print "FAILED: " shown(found[i]) " is in the folder but not listed in SHA256SUMS"
            bad++
        }
    }
    if (!bad) print "ok: SHA256SUMS lists " count " files, each with its SHA-256, and the folder holds no other file"
}' "$work/hashes" "$work/found" "$work/odd" SHA256SUMS > "$work/part"
part $? SHA256SUMS

# 2. The tenant chain: no control character, seq 1, 2, ... in order, each prev the SHA-256 of the line before, one
#    chain and one tenant, ending with the export entry that names this SHA256SUMS and no artefacts. Only the
#    entries before it cite artefacts.
control=0
if ! plain_copy evidence/entries.jsonl entries; then
    line 'FAILED: evidence/entries.jsonl holds a control character'
    control=1
fi
hash_lines "$work/entries.text" entries
awk -v sums="$sums_sha" -v bad="$control" "$PARSE"'
FILENAME == ARGV[1] { line_sha[$1] = $2; next }
{
    # The line before is not the last one, so the artefacts it names are cited.
    for (i = 1; i <= held; i++) print held_sha[i] > (ENVIRON["VERIFY_WORK"] "/cited")
    held = 0
    lines = FNR
    if (!parse($0)) {
        print "FAILED: evidence/entries.jsonl line " FNR " is not a canonical evidence entry"
        bad++
        expect++
        last_type = ""
        next
    }
    if (FNR == 1) {
        chain = E_chain
        tenant = E_tenant
        expect = 1
        if (E_tenant == "null") {
            print "FAILED: evidence/entries.jsonl line 1 is a system entry, not a tenant entry"
            bad++
        }
        if (E_prev != "0000000000000000000000000000000000000000000000000000000000000000") {
            print "FAILED: evidence/entries.jsonl line 1: prev is not 64 zeros, so it is not the start of the chain"
            bad++
        }
    } else {
        expect++
        if (E_chain != chain || E_tenant != tenant) {
            print "FAILED: evidence/entries.jsonl line " FNR " is on another chain or of another tenant than line 1"
            bad++
        }
        if (E_prev != line_sha[FNR - 1]) {
            print "FAILED: evidence/entries.jsonl line " FNR ": prev is not the SHA-256 of line " (FNR - 1)
            bad++
        }
    }
    if (E_seq + 0 != expect) {
        print "FAILED: evidence/entries.jsonl line " FNR " has seq " E_seq "; expected " expect
        bad++
        expect = E_seq + 0
    }
    print E_seq, line_sha[FNR], E_recorded > (ENVIRON["VERIFY_WORK"] "/tenant.seqs")
    held = E_arts
    for (i = 1; i <= E_arts; i++) held_sha[i] = E_art_sha[i]
    last_seq = E_seq
    last_type = E_type
    last_subject = E_subject
}
END {
    printf "%s %s\n", (chain == "" ? "-" : chain), (last_seq == "" ? 0 : last_seq) > (ENVIRON["VERIFY_WORK"] "/tenant.chain")
    if (lines == 0) {
        print "FAILED: evidence/entries.jsonl holds no entries"
        exit 0
    }
    if (!bad) print "ok: evidence/entries.jsonl: tenant chain " chain ", entries 1 to " last_seq ", each linked to the one before"
    named = substr(last_subject, 15, 64)
    if (last_type != "export") {
        print "FAILED: the last entry of evidence/entries.jsonl is not an export entry"
        exit 0
    }
    if (held) print "FAILED: the export entry names artefacts, which it must not"
    if (substr(last_subject, 1, 14) != "{\"checksums\":\"" || named !~ /^[0-9a-f]+$/ || length(named) != 64) {
        print "FAILED: the export entry names no SHA256SUMS"
    } else if (named != sums) {
        print "FAILED: the export entry names another SHA256SUMS"
    } else if (!held) {
        print "ok: the last entry (seq " last_seq ") is the export entry, and it names this SHA256SUMS"
    }
}' "$work/entries.hashes" "$work/entries.text" > "$work/part"
part $? evidence/entries.jsonl
: >> "$work/tenant.seqs"
: >> "$work/cited"
read -r tenant_chain tenant_last < "$work/tenant.chain"

# 3. System entries: no control character, strictly increasing seqs on one chain without a tenant; within each run
#    of consecutive seqs, each prev is the SHA-256 of the line before.
: > "$work/system.seqs"
: > "$work/system.runs"
: > "$work/system.artefacts"
if [ -f evidence/system.jsonl ]; then
    control=0
    if ! plain_copy evidence/system.jsonl system; then
        line 'FAILED: evidence/system.jsonl holds a control character'
        control=1
    fi
    hash_lines "$work/system.text" system
    awk -v bad="$control" "$PARSE"'
    FILENAME == ARGV[1] { line_sha[$1] = $2; next }
    {
        lines = FNR
        if (!parse($0)) {
            print "FAILED: evidence/system.jsonl line " FNR " is not a canonical evidence entry"
            bad++
            have_last = 0
            next
        }
        if (E_tenant != "null") {
            print "FAILED: evidence/system.jsonl line " FNR " is a tenant entry, not a system entry"
            bad++
        }
        if (chain == "") {
            chain = E_chain
        } else if (E_chain != chain) {
            print "FAILED: evidence/system.jsonl line " FNR " is on another chain than the lines before"
            bad++
        }
        if (have_last && E_seq + 0 <= last + 0) {
            print "FAILED: evidence/system.jsonl line " FNR ": seq " E_seq " is not above the seq of the line before"
            bad++
        }
        if (have_last && E_seq + 0 == last + 1) {
            if (E_prev != line_sha[FNR - 1]) {
                print "FAILED: evidence/system.jsonl line " FNR " (seq " E_seq "): prev is not the SHA-256 of the line before"
                bad++
            }
            run_end = E_seq
        } else {
            if (runs) print run_start, run_end > (ENVIRON["VERIFY_WORK"] "/system.runs")
            runs++
            run_start = run_end = E_seq
        }
        print E_seq, line_sha[FNR], E_recorded > (ENVIRON["VERIFY_WORK"] "/system.seqs")
        for (i = 1; i <= E_arts; i++) print E_seq, E_art_name[i], E_art_sha[i] > (ENVIRON["VERIFY_WORK"] "/system.artefacts")
        last = E_seq
        have_last = 1
    }
    END {
        if (runs) print run_start, run_end > (ENVIRON["VERIFY_WORK"] "/system.runs")
        print (chain == "" ? "-" : chain) > (ENVIRON["VERIFY_WORK"] "/system.chain")
        if (bad) exit 0
        if (lines == 0) {
            print "ok: evidence/system.jsonl holds no system entries"
        } else {
            print "ok: evidence/system.jsonl: system chain " chain ", " lines " entries in " runs (runs == 1 ? " run" : " runs") ", each entry of a run linked to the one before"
        }
    }' "$work/system.hashes" "$work/system.text" > "$work/part"
    part $? evidence/system.jsonl
else
    # Missing: a failure, reported with the required files.
    printf '%s\n' - > "$work/system.chain"
fi
read -r system_chain < "$work/system.chain"

# 4. Anchors: token.tsr and trust.pem are the files anchor.txt names; each leaf is the hash of the entry at its
#    seq, and its proof leads to the root; gen-time is the token's time; the token signs the root, checked at
#    gen-time against the trust file (-t), or without -t against the dossier's own trust.pem. The fingerprints of
#    the certificates are printed so that they can be compared with the provider's published ones. The provider and
#    qualified lines of anchor.txt are printed as what anchor.txt names: nothing checks them.
if [ -z "$trustfile" ]; then
    line 'note: no trust file given (-t): the tokens are checked only against the certificates this dossier ships'
fi
anchors=0
verified=0
: > "$work/anchor.ids"
for dir in anchors/*; do
    if [ -d "$dir" ]; then
        anchors=$((anchors + 1))
        id=${dir#anchors/}
        case $id in
            '' | *[!0-9]*) line "FAILED: anchors/$(printf '%s' "$id" | tr -c 'A-Za-z0-9._-' '?') is not an anchor folder" ;;
            *) printf '%s\n' "$id" >> "$work/anchor.ids" ;;
        esac
    fi
done
sort -n "$work/anchor.ids" > "$work/anchor.order"
# Every leaf that is not the tenant's must be of one and the same chain, the system chain: the one of
# evidence/system.jsonl, or when that holds no entry, the chain of the first such leaf.
other_chain=$system_chain
# The anchors in id order; the loop reads them on descriptor 3, so no command inside can take its input.
while read -r id <&3; do
    dir=anchors/$id
    if [ ! -f "$dir/anchor.txt" ]; then
        line "FAILED: anchor $id: anchor.txt is missing"
        continue
    fi
    if ! awk -v id="$id" "$EPOCH"'
    function hex(x) {
        return length(x) == 64 && x ~ /^[0-9a-f]+$/
    }
    NR == 1 { if ($0 !~ /^anchor [0-9]+$/ || $2 != id) bad = 1; next }
    NR == 2 { if ($0 !~ /^root [0-9a-f]+$/ || !hex($2)) bad = 1; root = $2; next }
    # Every number of a leaf line and the tree size: at most 15 digits, so exact in awk (as for entries). The tree
    # size and the leaf index also go to shell arithmetic, which reads a leading zero as octal: they have none.
    NR == 3 { if ($0 !~ /^tree-size [1-9][0-9]*$/ || length($2) > 15) bad = 1; size = $2; next }
    NR == 4 {
        if ($0 !~ /^gen-time [0-9]+ [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9][.][0-9][0-9][0-9]Z$/) bad = 1
        seconds = $2
        gentime = $3
        same = (epoch(substr($3, 1, 4), substr($3, 6, 2), substr($3, 9, 2), substr($3, 12, 2), substr($3, 15, 2), substr($3, 18, 2)) == $2 + 0)
        next
    }
    NR == 5 { if ($0 !~ /^provider [a-z0-9-]+$/) bad = 1; provider = $2; next }
    NR == 6 { if ($0 !~ /^qualified (true|false)$/) bad = 1; qualified = $2; next }
    NR == 7 { if ($0 !~ /^token [0-9a-f]+$/ || !hex($2)) bad = 1; token = $2; next }
    NR == 8 { if ($0 !~ /^trust ([0-9a-f]+|-)$/ || ($2 != "-" && !hex($2))) bad = 1; trust = $2; next }
    /^leaf [0-9]+ [0-9]+ [0-9a-f]+ (0|[1-9][0-9]*)$/ && length($2) <= 15 && length($3) <= 15 && hex($4) && length($5) <= 15 && $5 + 0 < size + 0 { leaves++; leaf[leaves] = $2 " " $3 " " $4 " " $5; next }
    /^proof [0-9a-f]+$/ && hex($2) && leaves > 0 { leaf[leaves] = leaf[leaves] " " $2; next }
    { bad = 1 }
    END {
        if (bad || NR < 8) exit 1
        print root, size, seconds, gentime, provider, qualified, token, trust, (same ? "same" : "differ") > (ENVIRON["VERIFY_WORK"] "/anchor")
        printf "" > (ENVIRON["VERIFY_WORK"] "/anchor.leaves")
        for (i = 1; i <= leaves; i++) print leaf[i] > (ENVIRON["VERIFY_WORK"] "/anchor.leaves")
    }' "$dir/anchor.txt"; then
        line "FAILED: anchor $id: anchor.txt is not in the anchor format"
        continue
    fi
    read -r root size seconds gentime provider qualified token trust same < "$work/anchor"

    if [ "$same" != same ]; then
        line "FAILED: anchor $id: the two forms of gen-time in anchor.txt differ"
    fi
    if [ ! -f "$dir/token.tsr" ]; then
        line "FAILED: anchor $id: token.tsr is missing"
    elif [ "$(hash_of "$dir/token.tsr")" != "$token" ]; then
        line "FAILED: anchor $id: token.tsr is not the token that anchor.txt names"
    fi
    # The stored certificate chain is used only when it is the one anchor.txt names.
    chain_file=
    if [ "$trust" = - ]; then
        if [ -z "$trustfile" ]; then
            line "FAILED: anchor $id: no certificate chain is stored with this anchor, so without -t its token cannot be checked"
        fi
    elif [ ! -f "$dir/trust.pem" ]; then
        line "FAILED: anchor $id: trust.pem is missing"
    elif [ "$(hash_of "$dir/trust.pem")" != "$trust" ]; then
        line "FAILED: anchor $id: trust.pem is not the certificate chain that anchor.txt names"
    else
        chain_file=$dir/trust.pem
    fi

    : > "$work/anchor.covers"
    token_ok=0
    while read -r chain seq entry index proof; do
        problem=0
        if [ "$chain" != "$tenant_chain" ] && [ "$other_chain" = - ]; then
            other_chain=$chain
        fi
        if [ "$chain" = "$tenant_chain" ]; then
            what="entry $seq of evidence/entries.jsonl"
            stored=$(awk -v seq="$seq" '$1 == seq { print $2; exit }' "$work/tenant.seqs")
        elif [ "$chain" = "$other_chain" ]; then
            what="entry $seq of evidence/system.jsonl"
            stored=$(awk -v seq="$seq" '$1 == seq { print $2; exit }' "$work/system.seqs")
            if [ -z "$stored" ]; then
                what="an entry this dossier does not hold"
                stored=-
            fi
        else
            line "FAILED: anchor $id: it has a leaf for chain $chain, which this dossier does not hold"
            problem=1
            stored=-
        fi
        if [ -z "$stored" ]; then
            line "FAILED: anchor $id: the leaf for chain $chain seq $seq names $what, which is missing"
            problem=1
        elif [ "$stored" != - ] && [ "$stored" != "$entry" ]; then
            line "FAILED: anchor $id: the leaf for chain $chain seq $seq does not match $what"
            problem=1
        fi
        # $proof is a list of hex hashes, split into arguments on purpose.
        # shellcheck disable=SC2086
        if ! proves "$entry" "$index" "$size" "$root" $proof; then
            line "FAILED: anchor $id: the proof of the leaf for chain $chain seq $seq does not lead to the root"
            problem=1
        fi
        if [ "$problem" -eq 0 ]; then
            line "ok: anchor $id: the leaf for chain $chain seq $seq is $what, and its proof leads to the root"
            # A leaf that matches an entry of the dossier covers it once the token verifies.
            if [ "$stored" != - ] && [ "$chain" = "$tenant_chain" ]; then
                printf 'tenant %s\n' "$seq" >> "$work/anchor.covers"
            elif [ "$stored" != - ]; then
                printf 'system %s\n' "$seq" >> "$work/anchor.covers"
            fi
        fi
    done < "$work/anchor.leaves"

    if [ -f "$dir/token.tsr" ]; then
        describe_signer "$dir/token.tsr" "anchor $id"
    fi
    if [ -f "$dir/trust.pem" ]; then
        describe_pem "$dir/trust.pem" "anchor $id: trust.pem certificate"
    fi
    if [ -f "$dir/token.tsr" ]; then
        token_seconds=$(openssl ts -reply -in "$dir/token.tsr" -token_in -text < /dev/null 2>/dev/null |
            sed -n 's/^Time stamp: //p' |
            awk "$EPOCH"'{
                month = index("JanFebMarAprMayJunJulAugSepOctNovDec", $1)
                split($3, clock, ":")
                if (NF == 5 && month % 3 == 1) print epoch($4, (month + 2) / 3, $2, clock[1], clock[2], int(clock[3]))
            }')
        if [ "$token_seconds" != "$seconds" ]; then
            line "FAILED: anchor $id: gen-time in anchor.txt is not the time in token.tsr"
        fi
    fi
    # anchor.txt's provider and qualified lines are the dossier's word: no anchor binds them, and nothing checks them.
    named="anchor.txt names provider $provider, qualified $qualified (not checked: compare the signer's fingerprint above with the provider's published certificate)"
    if [ -f "$dir/token.tsr" ] && [ -n "$trustfile" ]; then
        if [ -n "$chain_file" ]; then
            set -- -untrusted "$chain_file"
        else
            set --
        fi
        if openssl ts -verify -digest "$root" -token_in -in "$dir/token.tsr" -CAfile "$trustfile" "$@" \
            -attime "$seconds" < /dev/null > /dev/null 2>&1; then
            token_ok=1
            line "ok: anchor $id: the token signs the root at $gentime, checked against the trust file; $named"
        else
            line "FAILED: anchor $id: the token does not verify for the root at gen-time against the trust file"
        fi
    elif [ -f "$dir/token.tsr" ] && [ -n "$chain_file" ]; then
        if openssl ts -verify -digest "$root" -token_in -in "$dir/token.tsr" -CAfile "$chain_file" \
            -attime "$seconds" < /dev/null > /dev/null 2>&1; then
            token_ok=1
            line "ok: anchor $id: the token signs the root at $gentime, checked only against its own trust.pem; $named"
        else
            line "FAILED: anchor $id: the token does not verify for the root at gen-time with its own trust.pem"
        fi
    fi
    if [ "$token_ok" -eq 1 ]; then
        verified=$((verified + 1))
        sed -n 's/^tenant //p' "$work/anchor.covers" >> "$work/tenant.leaves"
        sed -n 's/^system //p' "$work/anchor.covers" >> "$work/system.leaves"
        # "<gen-time> <anchor id> <tenant|system> <seq>" per leaf it covers, for the notes of check 5.
        awk -v id="$id" -v at="$gentime" '{ print at, id, $1, $2 }' "$work/anchor.covers" >> "$work/firsts"
    fi
done 3< "$work/anchor.order"
if [ "$anchors" -eq 0 ]; then
    line 'note: the dossier holds no anchor'
fi

# 5. What the anchors cover, counting only leaves of anchors whose token verified: tenant entries up to the highest
#    tenant leaf; in each run of system entries, every entry up to the highest system leaf must reach a leaf within
#    its run. Later entries are not yet timestamped: not a failure, but not verified either. The export entry, the
#    last tenant entry, is never timestamped in its own dossier and does not count.
#    Then, as notes that change no exit code: the anchors whose token verified, in gen-time order (ties by anchor
#    id), each with the entries it is the first to timestamp and the earliest and latest times those entries were
#    recorded, per chain and, for the system chain, per run. An anchor made long after an entry it first timestamps
#    shows there. Then, in seq order, each entry recorded before the entry before it (in the system chain, within
#    its run).
sort -k1,1 -k2,2n -k4,4n "$work/firsts" > "$work/firsts.sorted"
awk -v last="$tenant_last" "$PARSE"'
# Notes the anchor of the rows read last, if its highest tenant leaf is above those of the anchors before it.
function flush(    b) {
    if (rows && top > high) {
        b = top < last + 0 ? top : last - 1
        if (high + 1 <= b) notes = notes first("tenant", high + 1, b, id, at)
        high = top
    }
}
FILENAME == ARGV[1] { if ($1 + 0 > covered) covered = $1 + 0; next }
FILENAME == ARGV[2] { recorded[$1 + 0] = $3; seqs_held++; next }
$3 == "tenant" {
    # The rows of one anchor are next to each other, its highest leaf last.
    if (rows && $2 != id) flush()
    rows++
    id = $2
    at = $1
    top = $4 + 0
}
END {
    flush()
    last += 0
    if (last < 1) exit 0
    if (covered > 0) print "ok: tenant chain: entries 1 to " covered " link to a leaf of an anchor whose token verified"
    printf "%s", notes
    # In seq order; no further than the entries read, since a chain that failed check 2 can claim any seq.
    for (s = 2; s <= last && s <= seqs_held; s++) printf "%s", backwards("tenant", s)
    if (covered < last - 1) {
        print "note: tenant chain: " untimed(covered + 1, last - 1) " not yet timestamped when the dossier was made"
        print last - 1 - covered, "tenant " range(covered + 1, last - 1) > (ENVIRON["VERIFY_WORK"] "/untimed")
    }
    if (covered < last) print "note: tenant chain: entry " last " is the export entry, which is never timestamped in its own dossier"
}' "$work/tenant.leaves" "$work/tenant.seqs" "$work/firsts.sorted" > "$work/part"
part $? "the tenant chain's anchoring"
awk "$PARSE"'
FILENAME == ARGV[1] { leaf[++leaves] = $1 + 0; if ($1 + 0 > highest) highest = $1 + 0; next }
FILENAME == ARGV[2] { recorded[$1 + 0] = $3; seqs_held++; next }
FILENAME == ARGV[3] {
    if ($3 == "system") {
        rows++
        row_at[rows] = $1
        row_id[rows] = $2
        row_seq[rows] = $4 + 0
    }
    next
}
{
    from = $1 + 0
    to = $2 + 0
    reached = 0
    for (i = 1; i <= leaves; i++) if (leaf[i] >= from && leaf[i] <= to && leaf[i] > reached) reached = leaf[i]
    low = from > reached + 1 ? from : reached + 1
    high = to < highest ? to : highest
    if (low <= high) {
        print "FAILED: evidence/system.jsonl: " range(low, high) (low == high ? " does" : " do") " not link to a leaf of an anchor whose token verified"
        bad++
    }
    low = from > highest + 1 ? from : highest + 1
    if (low <= to) {
        later = later "|" untimed(low, to)
        print to - low + 1, "system " range(low, to) >> (ENVIRON["VERIFY_WORK"] "/untimed")
    }
    # The anchors in gen-time order, each with its highest leaf in this run: one above those before it is the first
    # to timestamp the entries between.
    top = from - 1
    for (i = 1; i <= rows; i = j) {
        reach = 0
        for (j = i; j <= rows && row_id[j] == row_id[i]; j++) if (row_seq[j] >= from && row_seq[j] <= to) reach = row_seq[j]
        if (reach > top) {
            notes = notes first("system", top + 1, reach, row_id[i], row_at[i])
            top = reach
        }
    }
    # Within the run, each entry recorded before the one before it.
    for (s = from + 1; s <= to; s++) steps = steps backwards("system", s)
    runs++
}
END {
    if (runs && !bad && highest > 0) print "ok: system chain: every entry up to seq " highest " links to a leaf of an anchor whose token verified"
    printf "%s", notes
    printf "%s", steps
    n = split(later, parts, "|")
    for (i = 2; i <= n; i++) print "note: system chain: " parts[i] " not yet timestamped when the dossier was made"
}' "$work/system.leaves" "$work/system.seqs" "$work/firsts.sorted" "$work/system.runs" > "$work/part"
part $? "the system entries' anchoring"

# 6. Artefacts: each file is named by its SHA-256, and some tenant entry before the export entry names it. A folder
#    inside that find cannot read is a failure, as in check 1.
: > "$work/artefacts.found"
if [ -d artefacts ] && ! find artefacts -type f > "$work/artefacts.found" 2> /dev/null; then
    line 'FAILED: the artefacts folder could not be read in full'
fi
sort "$work/artefacts.found" > "$work/artefacts"
awk '
function shown(p) {
    gsub("[^A-Za-z0-9._/-]", "?", p)
    return p
}
FILENAME == ARGV[1] { sha[$2] = $1; next }
FILENAME == ARGV[2] { cited[$1] = 1; next }
{
    count++
    name = substr($0, 11)
    if (length(name) != 64 || name !~ /^[0-9a-f]+$/) {
        print "FAILED: " shown($0) " is not named by a SHA-256"
        bad++
        next
    }
    if (sha[$0] != name) {
        print "FAILED: " $0 ": its content does not match its name"
        bad++
    }
    if (!(name in cited)) {
        print "FAILED: " $0 ": no entry before the export entry names it"
        bad++
    }
}
END {
    if (!bad) print "ok: artefacts: " (count + 0) " files, each named by its SHA-256 and by an entry of evidence/entries.jsonl"
}' "$work/hashes" "$work/cited" "$work/artefacts" > "$work/part"
part $? artefacts

# 7. Ledger citations: each names a system entry of this dossier and an artefact of it; a body is the document. A
#    missing file is a failure, reported with the required files.
if [ -f ledger/citations.txt ]; then
    awk '
    FILENAME == ARGV[1] { present[$1] = 1; next }
    FILENAME == ARGV[2] { artefact[$1 " " $2 " " $3] = 1; next }
    {
        count++
        if ($0 !~ /^[a-z0-9-]+ [A-Za-z0-9._:-]+ [a-z]+ [0-9T:.Z-]+ [0-9]+ [0-9a-f]+ (body|manifest) [0-9a-f]+$/ || length($6) != 64 || length($8) != 64) {
            print "FAILED: ledger/citations.txt line " FNR " is not in the citation format"
            bad++
        } else if (!($5 in present)) {
            print "FAILED: ledger/citations.txt line " FNR ": system seq " $5 " is not in evidence/system.jsonl"
            bad++
        } else if (!(($5 " " $7 " " $8) in artefact)) {
            print "FAILED: ledger/citations.txt line " FNR ": system entry " $5 " has no " $7 " artefact with that SHA-256"
            bad++
        } else if ($7 == "body" && $6 != $8) {
            print "FAILED: ledger/citations.txt line " FNR ": the document is not the body it names"
            bad++
        }
    }
    END {
        if (bad) exit 0
        if (count) print "ok: ledger/citations.txt: " count " citations, each naming an artefact of its system entry"
        else print "ok: ledger/citations.txt holds no citations"
    }' "$work/system.seqs" "$work/system.artefacts" ledger/citations.txt > "$work/part"
    part $? ledger/citations.txt
fi

if grep '^FAILED: ' "$work/report" > /dev/null; then
    say 'dossier NOT verified'
    exit 1
fi
if [ -z "$trustfile" ]; then
    say 'dossier consistent; the timestamp signers were checked only against certificates shipped in the dossier: run again with -t <your trust file>'
    exit 3
fi
if [ "$verified" -eq 0 ]; then
    say 'dossier consistent; it holds no anchor, so none of its entries is timestamped: export again after the next hourly anchor'
    exit 4
fi
if [ -s "$work/untimed" ]; then
    awk '{
        count += $1
        $1 = ""
        what[++n] = substr($0, 2)
    }
    END {
        text = what[1]
        for (i = 2; i <= n; i++) text = text (i == n ? " and " : ", ") what[i]
        print "dossier consistent; " text (count == 1 ? " is" : " are") " not yet timestamped: export again after the next hourly anchor"
    }' "$work/untimed"
    exit 4
fi
say 'entries timestamped: every entry before the export entry is covered by an anchor whose token verified against your trust file, which shows when they existed, not who wrote them; dossier.json, dossier.pdf, ledger/citations.txt, README-verify.md, verify.sh, the provider and qualified lines of anchor.txt and the export entry itself are bound only by the export entry, which is not yet timestamped'
exit 0
