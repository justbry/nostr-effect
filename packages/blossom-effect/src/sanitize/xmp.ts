/**
 * Location in XMP packets (stage 4), shared by the image and MP4 paths: detect
 * it (the relay's check under `keep`) and blank it (the sanitizer's `keep`).
 *
 * Location properties are matched by LOCAL name (the part after the last `:`),
 * with any namespace prefix of any length or none (a default namespace,
 * `<GPSLatitude xmlns="...">`), case-insensitively: `GPS*` (`exif:GPSLatitude`,
 * `drone-dji:GpsLatitude`, ...), the place names City, State, Country,
 * CountryCode, Location, LocationCreated, LocationShown, Sublocation, Province,
 * ProvinceState, and the IPTC creator contact address `CiAdr*` (CiAdrCity,
 * CiAdrCtry, CiAdrExtadr, CiAdrRegion, CiAdrPcode). Over-matching a
 * non-location property of the same local name only costs that property under
 * `keep`.
 *
 * A packet that is not ASCII/UTF-8 (a UTF-16/32 byte-order mark, or a NUL byte
 * before the trailing NUL padding some writers add) cannot be read by these
 * patterns, so it counts as carrying location. So does a packet over
 * MAX_XMP_BYTES: it is refused under `keep` and dropped by the sanitizer.
 *
 * Blanking overwrites each property (attribute or whole element) with spaces,
 * so the packet keeps its length and no container offset or length changes.
 * When targeted blanking leaves anything detectable (an unclosed element, an
 * unreadable encoding), the whole packet becomes spaces (same length).
 *
 * Every scan is linear: a name is one run of name characters (prefix and local
 * name together, so no start position rescans a run), elements and attribute
 * values are found with `indexOf`, and a miss is remembered so it is never
 * searched again.
 *
 * Bytes are read as latin1 (one char per byte), so UTF-8 content outside the
 * matches is untouched byte for byte.
 */
const LOCAL_NAME =
  /^(?:GPS\w*|CiAdr\w*|City|State|Country|CountryCode|Location|LocationCreated|LocationShown|Sublocation|Province|ProvinceState)$/i

/** Largest XMP packet scanned; a larger one counts as carrying location. */
export const MAX_XMP_BYTES = 8 * 1024 * 1024

/** Whether an XMP property's local name (no prefix) is a location property. */
export const isXmpLocationName = (local: string): boolean => LOCAL_NAME.test(local)

/** Whether a qualified name (`prefix:local` or `local`) is a location property. */
const isLocation = (name: string): boolean => isXmpLocationName(name.slice(name.lastIndexOf(":") + 1))

/** A name: one run of characters that cannot end or delimit it. */
const NAME = String.raw`[^\s=<>/"'?!]+`
/** Start of an attribute: whitespace, name, `=`, opening quote. */
const ATTRIBUTE = new RegExp(String.raw`\s(${NAME})\s*=\s*(["'])`, "g")
/** Start of an attribute, quote or not (detection). */
const ATTRIBUTE_ANY = new RegExp(String.raw`\s(${NAME})\s*=`, "g")
/** Start of an element: `<name` then whitespace, `/` or `>`. */
const OPEN = new RegExp(String.raw`<(${NAME})(?=[\s/>])`, "g")

const latin1 = (bytes: Uint8Array): string => {
  let out = ""
  for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode(...bytes.subarray(i, i + 8192))
  return out
}

/** Whether any match of `re` in `text` names a location property. */
const anyLocation = (re: RegExp, text: string): boolean => {
  re.lastIndex = 0
  for (let m = re.exec(text); m !== null; m = re.exec(text)) if (isLocation(m[1] ?? "")) return true
  return false
}

/** Whether the packet is something other than ASCII/UTF-8 text (trailing NUL padding allowed). */
export const xmpUnreadable = (packet: Uint8Array): boolean => {
  if ((packet[0] === 0xfe && packet[1] === 0xff) || (packet[0] === 0xff && packet[1] === 0xfe)) return true
  let end = packet.length
  while (end > 0 && packet[end - 1] === 0) end--
  return packet.subarray(0, end).includes(0)
}

/** Whether an XMP packet carries any location property (or cannot be read). */
export const xmpHasLocation = (packet: Uint8Array): boolean => {
  if (packet.length > MAX_XMP_BYTES || xmpUnreadable(packet)) return true
  const text = latin1(packet)
  return anyLocation(ATTRIBUTE_ANY, text) || anyLocation(OPEN, text)
}

/** Ranges of every location element `<name .../>` or `<name ...>...</name>`. */
const elements = (text: string): Array<readonly [number, number]> => {
  const out: Array<readonly [number, number]> = []
  const missing = new Set<string>()
  // The first `>` after the last open searched: still the first `>` after any later open before it.
  let gt = -1
  OPEN.lastIndex = 0
  for (let m = OPEN.exec(text); m !== null; m = OPEN.exec(text)) {
    const name = m[1] ?? ""
    if (!isLocation(name)) continue
    if (gt < m.index) gt = text.indexOf(">", m.index)
    if (gt < 0) break
    if (text.charCodeAt(gt - 1) === 0x2f) {
      out.push([m.index, gt + 1])
      OPEN.lastIndex = gt + 1
      continue
    }
    if (missing.has(name)) continue
    const close = text.indexOf(`</${name}`, gt)
    const closeGt = close < 0 ? -1 : text.indexOf(">", close)
    if (closeGt < 0) {
      missing.add(name)
      if (missing.size > 16) break
      continue
    }
    out.push([m.index, closeGt + 1])
    OPEN.lastIndex = closeGt + 1
  }
  return out
}

/** Ranges of every location attribute `name="..."` or `name='...'`. */
const attributes = (text: string): Array<readonly [number, number]> => {
  const out: Array<readonly [number, number]> = []
  const unclosed = new Set<string>()
  ATTRIBUTE.lastIndex = 0
  for (let m = ATTRIBUTE.exec(text); m !== null; m = ATTRIBUTE.exec(text)) {
    if (!isLocation(m[1] ?? "")) continue
    const quote = m[2] ?? '"'
    if (unclosed.has(quote)) continue
    const end = text.indexOf(quote, m.index + m[0].length)
    if (end < 0) {
      unclosed.add(quote)
      continue
    }
    out.push([m.index, end + 1])
    ATTRIBUTE.lastIndex = end + 1
  }
  return out
}

/** A copy of `packet` with every location property overwritten by spaces (same length). */
export const blankXmpLocation = (packet: Uint8Array): Uint8Array => {
  const out = packet.slice()
  if (packet.length > MAX_XMP_BYTES) return out.fill(0x20)
  if (!xmpHasLocation(packet)) return out
  if (!xmpUnreadable(packet)) {
    const text = latin1(packet)
    for (const [start, end] of elements(text)) out.fill(0x20, start, end)
    const rest = latin1(out)
    for (const [start, end] of attributes(rest)) out.fill(0x20, start, end)
  }
  if (xmpHasLocation(out)) out.fill(0x20)
  return out
}
