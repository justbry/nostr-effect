/**
 * Media smoke against a running `alchemy dev` relay (workerd, local R2): the
 * front Worker serves Blossom media itself and asks the tenant's object one
 * `POST /__internal/media/authorize` per request. Unit tests fake that hop;
 * this proves it for real. Run by scripts/verify-cf.sh:
 *
 *   tsx scripts/cf-media-smoke.ts http://127.0.0.1:8788
 *
 * Needs DEV_SEED=true and DEV_PUBKEY_HEADER=true, membership not enforced.
 * Uses its own tenant host (`cf-media-smoke.test`), so the Buzz e2e tenant is
 * untouched. Every check is a hard assertion; exit 1 on the first failure.
 */
import { crc32, deflateSync } from "node:zlib"
import { randomBytes } from "node:crypto"
import {
  blossomAuth,
  check,
  newKey,
  originFromArgv,
  request,
  sha256Hex,
  signed,
  tenantHost,
  type Target,
} from "./cf-media-common.js"

/** A metadata-free 1x1 RGB PNG of a random colour (a fresh blob each run). */
const tinyPng = (): Uint8Array => {
  const chunk = (type: string, data: Buffer): Buffer => {
    const head = Buffer.alloc(8)
    head.writeUInt32BE(data.length, 0)
    head.write(type, 4, "ascii")
    const crc = Buffer.alloc(4)
    crc.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0)
    return Buffer.concat([head, data, crc])
  }
  const ihdr = Buffer.alloc(13)
  ihdr.writeUInt32BE(1, 0) // width
  ihdr.writeUInt32BE(1, 4) // height
  ihdr[8] = 8 // bit depth
  ihdr[9] = 2 // colour type RGB
  const scanline = Buffer.concat([Buffer.from([0]), randomBytes(3)])
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(scanline)),
    chunk("IEND", Buffer.alloc(0)),
  ])
}

const ran: string[] = []
const skipped: string[] = []
const pass = (name: string): void => {
  ran.push(name)
  console.log(`  ok    ${name}`)
}
const skip = (name: string, why: string): void => {
  skipped.push(name)
  console.log(`  skip  ${name}: ${why}`)
}

const errorOf = (body: Buffer): string => {
  try {
    return String((JSON.parse(body.toString()) as { error?: unknown }).error)
  } catch {
    return body.toString().slice(0, 120)
  }
}

const main = async (): Promise<void> => {
  const origin = originFromArgv()
  const t: Target = { origin, host: tenantHost(origin, "cf-media-smoke.test") }
  console.log(`cf-media-smoke: tenant ${t.host} via ${origin}`)

  const uploader = newKey()
  const png = tinyPng()
  const sha = sha256Hex(png)
  const path = `/media/${sha}.png`

  // --- upload, read, HEAD, ranges ------------------------------------------
  const up = await request(t, "PUT", "/upload", {
    authorization: blossomAuth(uploader, "upload", sha),
    "x-sha-256": sha,
    "content-type": "image/png",
  }, png)
  check(up.status === 200, `PUT /upload: want 200, got ${up.status} (${errorOf(up.body)})`)
  const descriptor = JSON.parse(up.body.toString()) as { sha256?: string; size?: number; type?: string; url?: string }
  check(descriptor.sha256 === sha, `PUT /upload: descriptor sha256 ${descriptor.sha256}, want ${sha}`)
  check(descriptor.size === png.byteLength, `PUT /upload: descriptor size ${descriptor.size}, want ${png.byteLength}`)
  check(descriptor.type === "image/png", `PUT /upload: descriptor type ${descriptor.type}, want image/png`)
  check(descriptor.url?.endsWith(path) === true, `PUT /upload: descriptor url ${descriptor.url} does not end with ${path}`)
  pass(`PUT /upload of a ${png.byteLength}-byte PNG -> 200 descriptor`)

  const get = await request(t, "GET", path, { authorization: blossomAuth(uploader, "get", sha) })
  check(get.status === 200, `GET ${path}: want 200, got ${get.status} (${errorOf(get.body)})`)
  check(Buffer.compare(get.body, Buffer.from(png)) === 0, `GET ${path}: body differs from the uploaded bytes`)
  check(get.headers["content-type"] === "image/png", `GET ${path}: content-type ${get.headers["content-type"]}`)
  pass("GET /media/<sha>.png -> 200, same bytes")

  const head = await request(t, "HEAD", path, { authorization: blossomAuth(uploader, "get", sha) })
  check(head.status === 200, `HEAD ${path}: want 200, got ${head.status}`)
  check(head.headers["content-length"] === String(png.byteLength), `HEAD ${path}: Content-Length ${head.headers["content-length"]}, want ${png.byteLength}`)
  check(head.body.byteLength === 0, `HEAD ${path}: carried a ${head.body.byteLength}-byte body`)
  pass(`HEAD -> 200, Content-Length ${png.byteLength}`)

  const part = await request(t, "GET", path, { authorization: blossomAuth(uploader, "get", sha), range: "bytes=0-3" })
  check(part.status === 206, `GET ${path} Range bytes=0-3: want 206, got ${part.status}`)
  check(part.headers["content-range"] === `bytes 0-3/${png.byteLength}`, `Range 0-3: Content-Range ${part.headers["content-range"]}`)
  check(Buffer.compare(part.body, Buffer.from(png.subarray(0, 4))) === 0, "Range 0-3: body is not the first 4 bytes")
  pass("Range bytes=0-3 -> 206")

  const bad = await request(t, "GET", path, {
    authorization: blossomAuth(uploader, "get", sha),
    range: `bytes=${png.byteLength + 10}-${png.byteLength + 20}`,
  })
  check(bad.status === 416, `GET ${path} unsatisfiable Range: want 416, got ${bad.status}`)
  check(bad.headers["content-range"] === `bytes */${png.byteLength}`, `416: Content-Range ${bad.headers["content-range"]}, want bytes */${png.byteLength}`)
  pass(`unsatisfiable Range -> 416, Content-Range bytes */${png.byteLength}`)

  // --- no token --------------------------------------------------------------
  const anonGet = await request(t, "GET", path)
  check(anonGet.status === 401, `GET ${path} without a token: want 401, got ${anonGet.status}`)
  const anonPut = await request(t, "PUT", "/upload", { "x-sha-256": sha }, png)
  check(anonPut.status === 401, `PUT /upload without a token: want 401, got ${anonPut.status}`)
  pass("no token -> 401 (GET and PUT)")

  // --- admission refusal: a community ban -----------------------------------
  // Membership is off here, so the refusal comes from a ban: an admin seeded with
  // the dev-only POST /dev/seed signs a kind 9040 and sends it over POST /events.
  const admin = newKey()
  const target = newKey()
  const before = await request(t, "GET", path, { authorization: blossomAuth(target, "get", sha) })
  check(before.status === 200, `GET before the ban: want 200, got ${before.status} (${errorOf(before.body)})`)
  const seeded = await request(t, "POST", "/dev/seed", { "content-type": "application/json" },
    Buffer.from(JSON.stringify({ role: "admin", pubkey: admin.pk })))
  check(seeded.status === 200, `POST /dev/seed admin: want 200, got ${seeded.status} (${errorOf(seeded.body)}); is DEV_SEED=true?`)
  const ban = signed(admin, 9040, [["p", target.pk], ["reason", "cf-media-smoke"]])
  const banned = await request(t, "POST", "/events", { "content-type": "application/json", "x-pubkey": admin.pk },
    Buffer.from(JSON.stringify(ban)))
  const banAnswer = JSON.parse(banned.body.toString()) as { accepted?: boolean; message?: string }
  check(banned.status === 200 && banAnswer.accepted === true,
    `POST /events kind 9040: want 200 accepted, got ${banned.status} ${banned.body.toString().slice(0, 160)}; is DEV_PUBKEY_HEADER=true?`)
  const refusedGet = await request(t, "GET", path, { authorization: blossomAuth(target, "get", sha) })
  check(refusedGet.status === 403, `GET by a banned key: want 403, got ${refusedGet.status} (${errorOf(refusedGet.body)})`)
  check(errorOf(refusedGet.body) === "relay membership required", `GET by a banned key: error "${errorOf(refusedGet.body)}"`)
  const refusedPut = await request(t, "PUT", "/upload", {
    authorization: blossomAuth(target, "upload", sha),
    "x-sha-256": sha,
  }, png)
  check(refusedPut.status === 403, `PUT /upload by a banned key: want 403, got ${refusedPut.status} (${errorOf(refusedPut.body)})`)
  pass("valid token of a banned key -> 403 relay membership required (GET and PUT; 200 before the ban)")

  // --- BUD-12 delete ----------------------------------------------------------
  const bystander = newKey()
  const notMine = await request(t, "DELETE", `/${sha}`, { authorization: blossomAuth(bystander, "delete", sha) })
  check(notMine.status === 403, `DELETE by a key that did not upload: want 403, got ${notMine.status} (${errorOf(notMine.body)})`)
  check(errorOf(notMine.body) === "not allowed by server policy", `DELETE by a non-uploader: error "${errorOf(notMine.body)}"`)
  const delToken = blossomAuth(uploader, "delete", sha)
  const deleted = await request(t, "DELETE", `/${sha}`, { authorization: delToken })
  check(deleted.status === 204, `DELETE /<sha> by the uploader: want 204, got ${deleted.status} (${errorOf(deleted.body)})`)
  const reused = await request(t, "DELETE", `/${sha}`, { authorization: delToken })
  check(reused.status === 401, `DELETE with a used token: want 401, got ${reused.status} (${errorOf(reused.body)})`)
  const gone = await request(t, "GET", path, { authorization: blossomAuth(uploader, "get", sha) })
  check(gone.status === 404, `GET after DELETE: want 404, got ${gone.status}`)
  pass("DELETE: non-uploader 403, uploader 204, reused token 401, then GET 404")

  const reup = await request(t, "PUT", "/upload", { authorization: blossomAuth(uploader, "upload", sha), "x-sha-256": sha }, png)
  check(reup.status === 200, `PUT /upload after DELETE: want 200, got ${reup.status} (${errorOf(reup.body)})`)
  const back = await request(t, "GET", path, { authorization: blossomAuth(uploader, "get", sha) })
  check(back.status === 200 && Buffer.compare(back.body, Buffer.from(png)) === 0, `GET after re-upload: want 200 and the same bytes, got ${back.status}`)
  pass("re-upload after DELETE -> 200, served again")

  const purgedGet = blossomAuth(uploader, "get", sha)
  const memberPurge = await request(t, "DELETE", path, { authorization: blossomAuth(uploader, "delete", sha, [["purge", "true"]]) })
  check(memberPurge.status === 403, `DELETE purge by a plain uploader: want 403, got ${memberPurge.status} (${errorOf(memberPurge.body)})`)
  const takedown = await request(t, "DELETE", path, { authorization: blossomAuth(admin, "delete", sha, [["purge", "true"]]) })
  check(takedown.status === 204, `DELETE purge by the admin: want 204, got ${takedown.status} (${errorOf(takedown.body)})`)
  const purged = await request(t, "GET", path, { authorization: purgedGet })
  check(purged.status === 404, `GET after the admin's purge: want 404, got ${purged.status}`)
  pass("hard purge: uploader 403, admin 204 on /media/<sha>.png, then GET 404")

  // --- what the dev stage cannot exercise -----------------------------------
  skip("404 for a host outside ALLOWED_HOSTS",
    "alchemy.run.ts does not bind ALLOWED_HOSTS, so every host is a tenant here (unit test: media/WorkerMedia.test.ts)")
  skip("503 while an import is open",
    "alchemy.run.ts binds neither RELAY_IMPORT_TOKEN nor ALLOWED_HOSTS; the import door answers 404 without both (unit tests: DoMediaAuthorize.test.ts, media/WorkerMedia.test.ts)")
  skip("404 for an R2 object without customMetadata",
    "the Worker only writes with customMetadata and there is no supported way to write local R2 directly (unit test: blossom-effect test/store.test.ts)")

  console.log(`cf-media-smoke OK: ${ran.length} checks ran, ${skipped.length} skipped`)
}

main().catch((error: unknown) => {
  console.error(`cf-media-smoke FAILED: ${error instanceof Error ? error.message : String(error)}`)
  process.exit(1)
})
