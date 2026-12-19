# MetaView

GTK4/libadwaita file metadata inspector. Open a file or drop it on the window.

| Format | What you get |
|---|---|
| **Any file** | MIME type, size, permissions, owner, timestamps (incl. birth time), entropy, MD5 / SHA-1 / SHA-256 |
| **Linux ELF** | class, arch, ABI, interpreter, SONAME, RPATH/RUNPATH, build-id, compiler, PIE / NX / RELRO / canary / FORTIFY / stripped, needed libs, imported + exported symbols, segments, sections with entropy, Go / Rust / UPX hints |
| **Linux core dumps** (ELF CORE) | program, signal and fault address, instruction and stack pointers, thread count, memory size, mapped files (memory and arguments are never shown) |
| **AppImage** | ELF info + embedded SquashFS header |
| **Windows PE** (.exe .dll .sys) | machine, subsystem, compile time, PDB path/GUID, ASLR / DEP / CFG, Authenticode image-hash, signature, nested-signature and RFC 3161 timestamp verification (no chain check) + certificates, version info, imports/exports, sections with entropy, packer & .NET hints |
| **Mach-O** (incl. universal) | per-arch CPU, file type, UUID, code signature, encryption, min OS, PIE flags, linked libs, rpaths, segments, exports |
| **APK** | package, versions, SDKs, launcher activity, debuggable / backup / cleartext flags, permissions (+ sensitive ones), components, ABIs, frameworks (Flutter, RN, Unity…), v1/v2/v3/v3.1 signing, v1 (JAR) and v2/v3 signature and content-digest verification (RSA, ECDSA P-256/P-384), signer certificate, native library ELF details incl. 16 KiB page-size readiness |
| **IPA** | bundle ID, versions, minimum iOS, device families, privacy permissions, URL schemes, ATS, frameworks and extensions, provisioning profile (type, expiry, entitlements, certificates), main executable Mach-O |
| **XAPK / APKS** | split APK list, manifest fields, full analysis of the base APK |
| **MSIX / APPX** (+ .msixbundle) | identity, publisher, architecture, target OS, capabilities, applications, signer certificate |
| **Python wheel** | metadata, tags, native extensions, RECORD hash verification |
| **Office (docx/xlsx/pptx) / OpenDocument** | author, dates, revision, application, hidden sheets, macros, ActiveX, embedded objects, external relationships, signature presence |
| **Office and OpenDocument review and hidden content** | tracked changes with authors and dates, comments and authors, hidden text, editing restrictions, hidden and very hidden sheets with dimensions and formula counts, defined names, external links, data connections, speaker notes, hidden slides, custom property names (text and cell values are never shown) |
| **.nupkg / .vsix** | id, version, authors, license, dependencies, target frameworks / install targets, signature presence |
| **Chrome .crx** | extension ID, manifest, permissions, CRX2 (RSA-SHA1) and CRX3 (RSA-SHA256) signature verification |
| **EPUB** | title, author, publisher, language, identifier, dates, manifest/spine size, scripted content, DRM / signature presence |
| **MSI** | summary info, product name / version / manufacturer / codes, file and component counts, custom actions |
| **X.509 certificates / PEM** (.pem .crt .cer .der) | subject, issuer, validity, algorithms and key size, CA flag, alternative names, fingerprints, private-key presence |
| **SQLite** | page size, encoding, journal mode, user version, application ID, writing SQLite version |
| **Legacy Office (.doc / .xls / .ppt)** | title, author, dates, application, company, macros, embedded objects, encryption |
| **Legacy Word and PowerPoint** | Word comment count and authors, tracked-change authors, encryption flag; PowerPoint slide count |
| **Legacy Excel (.xls)** | sheet names with hidden, very hidden, chart and macro-sheet markers |
| **Outlook messages** (.msg) | class, subject, sender, recipients, sent and received times, flags, body kinds and sizes, attachment names and sizes (never the body text) |
| **.torrent** | name, info hash, trackers, web seeds, file list and sizes, private flag, creator, dates |
| **SVG** | size, title, description, script / event-handler / foreignObject / external-reference counts |
| **Microsoft Cabinet (.cab)** | cabinet set, folders, compression, file list with dates, path-traversal / absolute names |
| **WebAssembly** | validity, core module or component, imports (WASI use), exports, memories, producers, custom sections |
| **Browser extensions (.xpi, unpacked-zip WebExtensions)** | name, version, add-on ID, permissions, host access, content scripts, background type, signature presence |
| **macOS .pkg (XAR)** | product / component type, package IDs and versions, install location, install scripts, payload, signature presence (not verified) |
| **Apple .dmg** | UDIF version and flags, uncompressed size, partition names, encrypted images identified |
| **Windows .lnk** | target, arguments, working directory, icon, target timestamps and size, volume, and the tracker block (origin machine name, MAC address, file-ID creation time) |
| **Flatpak bundle** | app or runtime ID, architecture, branch, commit subject and date, installed and download size, runtime and SDK, command, sandbox permissions (sockets, devices, filesystems, D-Bus policy) and a list of notable broad access |
| **QCOW2 / VMDK / VHD / VHDX / VDI** | virtual and file size, cluster or grain size, encryption, backing or parent file, compression, dirty or corrupt flags, VMDK descriptor (create type, adapter, extents), VHD type and footer checksum |
| **Raw and hybrid ISO disk images (MBR / GPT)** | partition scheme, sector size, disk size, and per-partition type, size, start sector, label and flags |
| **GGUF / safetensors** | model name, architecture, quantization, context length, layers, vocabulary, parameter count, tensor types, and the safetensors header check and metadata |
| **pcap / pcapng** | packet and byte counts, first and last packet time, link type, snapshot length, capture interfaces and filter, capturing application and OS, protocol mix (ARP, IPv4/IPv6, TCP, UDP, ICMP) and common services by port |
| **.desktop / .flatpakref / .flatpakrepo** | name, exec line (flags shell wrappers), icon, categories, MIME types, actions and translations; Flatpak source URL, branch, runtime repository and whether a GPG key is embedded |
| **SSH keys** (.pub, authorized_keys, certificates, OpenSSH private keys) | type, size, SHA-256 fingerprint, comment, authorized_keys options; certificate type, key ID, serial, principals, validity, extensions and signing CA; for private keys whether a passphrase protects them, the cipher and KDF rounds, and the public half |
| **KeePass (.kdbx / .kdb)** | format version, cipher, compression, and key-derivation algorithm, iterations, memory and parallelism read from the unencrypted header |
| **Python pickle / PyTorch .pt / NumPy .npy** | pickle protocol, imported callables and a heuristic list of risky ones (`os.system`, `eval`, `subprocess`…) found without running anything; PyTorch archive version, byte order, tensor storages and TorchScript; .npy dtype, shape, size check, and the pickle inside object arrays (protocol 0 and 1 text pickles are not detected) |
| **OpenPGP** (.asc, .gpg, .pgp, .sig) | key algorithm, size or curve, fingerprint, key ID, creation and expiry, usage flags, user IDs, revocation, and whether a secret key is passphrase-protected; signature type, hash and issuer; recipients of encrypted messages. Version 4 keys only |
| **ONNX models** | IR version, producer, opset imports, metadata, graph name, node and operator counts, custom-domain operators, weight count and types, parameter total, external weight files, inputs and outputs with types and shapes |
| **Jupyter notebooks** | nbformat, kernel and language, cell counts, how many were run and how many keep saved output, saved images and error tracebacks, shell and pip magics, imported modules |
| **iCalendar / vCard** (.ics, .vcf) | calendar name, producer, method (invitations show as REQUEST), event, task and reminder counts, recurring events, attendees and organizers, online meeting links, first and last event, event list; contact counts and which fields they carry |
| **GPX / KML / KMZ** | creator, track points, length, duration, average speed, elevation range and ascent, bounding box, waypoints and placemarks, sensor data such as heart rate, and a flag that the file contains location history; KML network links |
| **Shapefile, GeoJSON, TopoJSON** (.shp, .shx, .dbf, .prj, .geojson) | shape type, record count, bounding box, dBASE field names and code page, coordinate system, GeoJSON feature and geometry tallies, property names and extent (attribute values are never shown) |
| **Java and PKCS#12 keystores** (.jks, .jceks, .p12, .pfx) | entry list with aliases and dates, certificate details, integrity MAC and iterations, which encryption protects each container (PBES2 vs legacy RC2/3DES), friendly names, and warnings for weak or missing protection. Nothing inside an encrypted container is shown without the password |
| **Python bytecode** (.pyc) | interpreter version from the magic number, source modification time and size, or the source hash and whether it is checked |
| **Subtitles** (.srt, .vtt, .ass, .ssa) | cue count, first and last timestamps, time on screen, reading speed, encoding and line endings; WebVTT blocks; ASS script info, styles and fonts |
| **bzip2, LZ4, cpio, ar** (.bz2, .lz4, .cpio, .a) | bzip2 block size; LZ4 frame flags, stored size and header checksum; cpio (newc and odc) entry list, setuid files and unsafe paths; ar members, GNU and BSD long names, symbol index |
| **Apache Parquet** (.parquet) | row, row-group and column counts, schema with logical types, compression codecs, compressed vs uncompressed size, writer, key/value metadata, and a note when written from pandas. Encrypted footers are reported but not read |
| **Apache Arrow IPC** (.arrow, .feather, .arrows) | file or stream, columns with types (including nested, decimal and timestamp zone), record batch and row counts, compression, schema metadata |
| **Apache Avro** (.avro) | codec, root schema and field types, record and block counts, user metadata |
| **Apache ORC** (.orc) | row, stripe and column counts, schema, compression (zlib, snappy and zstd footers are read), writer and version, user metadata |
| **Git internals** (.pack, .idx, .bundle, .git/index) | pack object counts by type and delta share with checksum verification; pack index consistency; bundle refs and prerequisites; staging-area entries, executables, symlinks, submodules, conflicts and extensions (index versions 2 to 4) |
| **Email** (.eml) | subject, sender, recipients, date, message ID, mailer, decoded MIME text, attachments with types and sizes, the Received chain, SPF/DKIM/DMARC verdicts and DKIM domains, and flags for a Reply-To or Return-Path that points to a different domain |
| **Container images** (docker save and OCI layout tars) | tags and platform, creation time, layers with unpacked file counts (gzip layers are read too), runtime user, entrypoint, ports, volumes, labels, build history, and environment variables with credential-looking values hidden and flagged |
| **Project manifests** (package.json, Cargo.toml, pyproject.toml, go.mod) | name, version, license and requirements; dependency counts; and supply-chain flags: npm install-time scripts, dependencies from git, URLs or local paths, wildcard versions, Go local replacements |
| **Lockfiles** (package-lock.json, yarn.lock, Cargo.lock, uv.lock, poetry.lock) | package and distinct-name counts, packages locked at several versions, where packages come from (registries, git, direct URLs, local), packages without integrity hashes, and npm packages that run install scripts |
| **SBOMs** (CycloneDX and SPDX JSON) | spec version, generator, subject, component or package counts, ecosystems, license tally, missing hashes or licenses, copyleft licenses, dependency edges, and CycloneDX vulnerabilities by severity |
| **HAR captures** (HTTP Archive) | recorder and browser, pages, request count and time span, hosts, methods, status classes, failed requests, plus the names (never values) of credentials, cookies and credential-like URL or body fields it contains |
| **ext2 / ext3 / ext4 images** | type from feature flags, label, UUID, block and volume size, free space, inodes, state, creation and last-write times, journal, feature lists |
| **cramfs / swap areas** | cramfs name, file count, blocks, edition, CRC and endianness; swap size, page size, label and UUID |
| **FITS** | observation keywords (object, telescope, instrument, date, exposure) and every HDU with image size and type or table columns |
| **MATLAB MAT-files** | header, byte order, and each variable with class and dimensions (v7.3 files are identified only) |
| **NetCDF classic / HDF5** | NetCDF dimensions, global and variable attributes, variables with types and shapes; HDF5 superblock version, sizes and declared length |
| **SQLite schema** | table, index, view and trigger counts, per-table row counts read from the b-trees, and recognition of common app databases (browsers, messaging, Anki) with a note on what they hold |
| **3D models** (STL, PLY, OBJ, glTF/GLB) | triangle and vertex counts, bounding box, dimensions, surface area and volume measured from the geometry; PLY elements, OBJ materials, glTF scene counts, extensions and external files |
| **AutoCAD DXF / DWG** | DXF version, units, layers with entity counts and visibility, blocks, entity tally and approximate extents; DWG version only |
| **Apple provisioning profiles** (.mobileprovision, .provisionprofile) | profile type (development, ad hoc, enterprise, App Store), team, app identifier, dates, device count, debuggable flag, entitlement names and the embedded signing certificates |
| **Time zone files** (TZif) | version, transition count and range, local time types with UTC offsets and DST flags, leap seconds, POSIX rule footer |
| **gettext catalogs** (.mo) | message, plural and context counts, language, project, translator, revision dates, plural rule and charset (message text is not shown) |
| **VPN configs** (WireGuard .conf, OpenVPN .ovpn) | endpoints, ports, routes and full-tunnel flag, hooks and scripts, inline blocks, cipher and digest, and findings such as embedded private keys, credential files, compression and weak crypto (keys are never shown) |
| **Credential files** (.env, .netrc, .git-credentials, .npmrc) | variable names, hosts and registries, secret-looking names, passwords embedded in URLs and well-known key prefixes; values are never shown |
| **Windows registry exports** (.reg) | header form, key and value counts, root keys, value types, deletions, and findings for autorun, service, Winlogon, AppInit and debugger-hijack keys |
| **Terraform / OpenTofu state** (.tfstate) | versions, serial, resource and instance counts by type, providers, outputs, and plain-text secret attributes by name (values are never shown) |
| **Image extras** (JPEG, PNG, WebP) | ICC colour profile, IPTC caption and credit fields, JPEG comments, PNG text chunks including AI generation settings (Stable Diffusion, ComfyUI), and C2PA content-credential markers |
| **Animated GIF, APNG and WebP** | frame count, total duration, average frame rate, loop count, transparency or alpha, lossy or lossless WebP |
| **Camera RAW** (DNG, CR2, ORF, RW2, RAF, Nikon/Sony TIFF-based) | camera, DNG version, sensor resolution, bit depth, layout and compression, embedded previews, plus EXIF and GPS |
| **FLV / MPEG transport streams** (.flv, .ts, .m2ts) | FLV codecs, tag counts and the onMetaData fields; TS programs, elementary streams, service name and provider, PCR-span duration (slightly short of the full length) and bitrate |
| **PE fingerprints** | import hash (imphash, matches pefile) and the decoded Rich header: build tool ids, builds and counts, newest toolchain, and whether the header checksum is intact |
| **.NET assemblies** | runtime version, assembly name and version, culture, IL-only / 32-bit / strong-name flags, target framework, type, method and field counts, P/Invoke imports and referenced assemblies with versions (read from the CLR metadata tables) |
| **Device trees, FIT, uImage, Android boot images, PDB** | DTB/DTBO model, compatible strings, CPU, memory and device counts (kernel arguments shown as present only); FIT images with type, arch, hashes and signatures; uImage type, OS, arch, addresses and CRC checks; Android boot header version, sizes, Android version and patch level (command line shown as present only); PDB GUID/age, streams, type counts, modules, machine and toolchain |
| **Go build info** | for Go executables (ELF, PE, Mach-O): Go version, main package and module, dependencies (replacements marked, local paths hidden), GOOS/GOARCH/CGO and VCS settings; compiler and linker flag values are never shown |
| **Rust dependencies (cargo-auditable)** | for Rust ELF binaries built with cargo auditable: root crate, package counts, and runtime and build-only dependencies with versions |
| **FBX, USD / USDZ** | FBX version, creator, model, geometry, material, texture and animation counts, vertex and polygon totals, embedded media; USD layer metadata (default prim, up axis, units), prim types, references; USDC section table; USDZ contents and default layer |
| **Configuration profiles (.mobileconfig)** | name, organization, identifier, scope, removal rules and payload types (Wi-Fi, VPN, certificates, restrictions...), also inside signed profiles; passwords, certificates and SSIDs are never shown |
| **PuTTY keys (.ppk)** | key type, size, SHA-256 fingerprint, comment, format version, encryption and Argon2 settings; the private half is never read |
| **.DS_Store** | the item names Finder remembered (including deleted ones), icon positions, comments and view settings, with a privacy note |
| **mbox mailboxes** | message count, date range, distinct senders and recipients, top senders and attachment counts (bodies and subjects are not shown) |
| **Internet shortcuts** (.url, .webloc) | target, scheme and host, and findings for file/javascript schemes, UNC targets, remote icons that leak Windows credentials, and embedded credentials |
| **WARC web archives** (.warc, .warc.gz) | record types, hosts captured, HTTP status classes, crawler software, capture dates and content size |
| **ZIM archives** (.zim, Kiwix) | format version, UUID, entry and cluster counts, main page, archive title, description, language, creator, date, tags, article counts by content type, completeness (no article text is read) |
| **DICOM** (.dcm) | modality, scanner, image size and bit depth, transfer syntax, de-identification flag; patient name, ID, birth date and similar fields are listed as present, never by value |
| **NIfTI** (.nii, .nii.gz) | version, dimensions, voxel size and units, data type, orientation codes, description |
| **Stata datasets** (.dta) | format, variable names and types, labels, observation count, save time (data values are never read) |
| **SPSS and SAS transport** (.sav, .zsav, .xpt) | cases, variables with types and labels, value label counts, code page, creation time, dataset name (data values are never read) |
| **Bioinformatics** (.fasta, .fastq, .sam, .bam, .vcf, .gff3) | sequence and read counts, lengths, GC content, N50, mean quality, references, read groups, programs, sample names, variant and feature counts (sequences and genotypes are never listed) |
| **HTML, JSON, JSON Lines, XML, CSV and TSV** | HTML title, language, meta tags, Open Graph, counts and external hosts; JSON and XML structure and key names; CSV column names, types and empty counts (cell and JSON values are never shown) |
| **Markdown, YAML, TOML and INI** | Markdown front matter, headings, words, links, code blocks and tasks; key and section names of config files (values are never shown) |
| **Windows minidump** (.dmp) | OS version, architecture, crashing exception, address and module, threads, process ID, module names (memory and paths are never shown) |
| **Blender, GIMP XCF, Windows WIM** | Blender version and pointer size; XCF version, size and colour mode; WIM version, compression and image names with architecture, build and size |
| **OVF / OVA virtual appliances** | system name, guest OS, hardware type, CPUs, memory, network adapters, disks with size and format, files, product and vendor (addresses and annotations are never shown) |
| **3MF** | units, object, vertex and triangle counts, build items, declared metadata (title, designer, application), extensions, slicer project hint |
| **TNEF (winmail.dat)** | message class, subject, sent date, attachment names and sizes (body text is never shown) |
| **RSS / Atom / OPML** | feed title, site host, item counts and date range, podcast enclosures; for OPML the subscription, folder and host counts (item text and URLs are never shown) |
| **EMF / WMF / OpenEXR** | metafile frame and device size, version, creating app and title; EXR windows, channels with sample type, compression, layout and header attribute names |
| **FictionBook, Krita, OpenRaster, Apple iWork** | FB2 title, authors, genres, series, publisher and section count; Krita and OpenRaster size, layers, hidden layers and author; Pages, Numbers and Keynote format version, build history, template and media count (annotations, layer names and content are never shown) |
| **Sketch, Figma** | Sketch app version, file format, page, artboard, image and shared-style counts, fonts used; Figma file name, export time, canvas encoding and version, image count; page, artboard and layer names are never shown |
| **Visio (.vsdx), XPS and other Open Packaging files** | Visio page and stencil counts, XPS document, page and font counts, and for any package with core properties the title, author, application and dates |
| **Comic archives** (.cbz) | page count and format, first page size, ComicInfo.xml series, issue, creators, publisher and date |
| **Kindle / Mobipocket** (.mobi, .azw, .azw3) | title, author, publisher, ISBN, ASIN, language, format version, DRM flag |
| **Playlists** (.m3u, .m3u8, .pls, .xspf, HLS) | entry count, titles, total duration; HLS variants, renditions, segments and encryption method (paths and key URIs are not shown) |
| **ICC colour profiles** (.icc, .icm) | description, class, colour space, version, copyright |
| **DjVu** (.djvu, .djv) | single or multi-page, page size, dpi, rotation, layers present (mask, background, text, annotations) |
| **Windows event logs** (.evtx) | format version, record count, oldest and newest record time, dirty/full state, header checksum |
| **Windows Prefetch** (.pf) | program, run count, last run times, volumes and files loaded (Windows 10 compressed files are identified only) |
| **AVI** (.avi) | frame size and rate, duration, video and audio codecs, metadata, OpenDML |
| **MPEG program streams** (.mpg, .mpeg, .vob) | MPEG-1 or MPEG-2, video size and frame rate, MPEG audio streams, DVD navigation packs, timestamp span |
| **Ogg video** (.ogv) | Theora, VP8 and other tracks, picture size, frame rate, audio parameters, duration, tags |
| **ASF / Windows Media** (.wmv, .wma, .asf) | duration, bitrate, streams and codecs, tags, DRM flag |
| **MIDI files** | format, tracks and names, timing, tempo and tempo changes, time signature, key, duration and note counts |
| **RTF documents** | title, author, company, dates, page and word counts, generator, and findings for embedded objects, remote templates and auto-updating links (body text is not read) |
| **PostScript / EPS** (.ps, .eps) | DSC header: title, creator, date, pages, bounding box and paper size, fonts, DOS EPS preview |
| **TeX DVI** (.dvi) | page count, generator comment, largest page content, magnification, fonts |
| **Kubernetes** (kubeconfig, YAML manifests) | clusters, contexts and credential methods; resource kinds, namespaces, images, and risks such as privileged containers, host mounts, floating tags and secrets (values never shown) |
| **GitHub Actions / Docker Compose** | triggers, jobs, runners, actions used, secrets referenced; services, images, volumes; findings such as unpinned actions, script injection, pull_request_target, privileged containers, host mounts and hardcoded secret variables |
| **NumPy .npz** | every array with its dtype and shape, and a warning for object arrays that need pickle to load |
| **PDF** | Info metadata, pages, revisions, encryption parameters, active-content markers, signature field count (signatures are not verified) |
| **PDF structure** | page sizes (A4, Letter and so on), fonts and whether embedded, images, bookmarks, attachments, link hosts, form field names and types (values are never read), tagging, language, PDF/A, and print / copy / modify permissions on encrypted files |
| **PNG / JPEG / GIF / WebP / TIFF / HEIC / JPEG XL / BMP / ICO / PSD** | dimensions, EXIF (camera, dates, serial), GPS position, XMP fields |
| **DDS, ICNS, Netpbm, PCX** | DDS size, mip levels, compression and cube/volume flags; ICNS icon sizes and encodings; PBM/PGM/PPM/PAM size, depth and comment; PCX size, bit depth and dpi |
| **SWF, MOD/XM/IT/S3M, CHM, QOI, TGA 2.0, KTX/KTX2** | SWF version, stage size, frame rate and content counts; tracker title, channels, patterns and samples; CHM title, language, topics, contents/index/search; QOI, TGA and KTX/KTX2 size, format, mip levels and layers |
| **LZOP, lzip, ARJ, LHA/LZH** | lzop method, level, original name, block count and uncompressed size; lzip dictionary size, members and sizes; ARJ host OS, entries, methods, encryption and names; LHA header level, methods, entries, sizes and names |
| **Gnumeric, AbiWord, SoundFont** | Gnumeric version, sheets with cell counts, hidden sheets, charts, comments and properties; AbiWord version, page setup, paragraph/table/image counts and properties; SoundFont version, bank name, presets, instruments, samples and sample rates |
| **TIFF structure, GeoTIFF, OME-TIFF, BigTIFF** | page count, compression, layout, resolution; GeoTIFF CRS (EPSG codes), pixel size and extent, no-data value; OME dimensions and pixel type; BigTIFF files, previously unrecognised |
| **tar / .gz / .xz / .zst** | entry list, owners, dates, path-traversal / setuid / escaping-symlink findings, gzip CRC |
| **7z / RAR5** | file list, sizes, dates, methods, encryption, header CRC checks (file contents are not verified) |
| **ISO 9660** | volume label, publisher, dates, Joliet, El Torito boot platforms, file list |
| **MP3 / FLAC / Ogg (Vorbis, Opus, Speex) / WAV / AIFF / M4A / AAC / APE / Musepack / WavPack** | tags (ID3, Vorbis comments, RIFF INFO, MP4, APE), cover art, duration, bitrate, sample rate, channels |
| **MP3 and M4A extras** | ID3v2 version and size, ID3v1 and APE tags, CBR or VBR, encoder and gapless delay and padding, ID3 and MP4 chapters, embedded cover art dimensions |
| **AC-3, E-AC-3, DTS, CAF, AU, VOC, TTA** | codec, sample rate, channel layout, bitrate, duration, CAF tags and AU annotation |
| **MP4 / MOV / MKV / WebM** | brands or document type, duration, tracks (codec, resolution, frame rate, bitrate, channels, language), title |
| **MP4 / MOV / MKV extras** | title, artist, date, comment and other tags, chapters, creation time, display rotation, H.264 / HEVC / AV1 profile and level, colour primaries and HDR transfer, audio channels and rate, track languages and handlers; Matroska tags, chapters, attachments, default / forced track flags |
| **TTF / OTF / TTC / WOFF / WOFF2 fonts** (WOFF2 header only) | family, style, version, designer, copyright, license, outline type, glyph count, weight, embedding permissions, variation axes |
| **AAB** | modules, archive contents, signing |
| **.deb** | control fields, dependency lists, maintainer scripts, full file list, md5sums check |
| **.rpm** | name/version/arch/license, scriptlets, requires/provides, file list, header/payload digest checks, PGP key ID |
| **SquashFS / snap** | version, compression, inode count, created time |
| **JAR / ZIP** | manifest (Main-Class, JDK…), v1 signature verification (RSA, ECDSA), signer certificate, compression ratio, entries |
| **Java .class** | class kind and hierarchy, Java release it targets, fields and methods in readable form, native methods and entry point, notable API use (processes, reflection, network, native or dynamic loading) and URLs in string constants |
| **Android .dex** | header integrity (size, Adler-32 and SHA-1), counts and method-limit use, classes and packages, notable API references (dynamic code loading, SMS, phone identifiers, reflection), URLs, and a note when names look minified |
| **Scripts** | shebang, line count, line endings |

`metaview --dump FILE...` prints reports as text without opening a window; add `--json` for one JSON object per line. The header's copy button copies the report to the clipboard.

## Install

Download the tarball for your architecture from the Releases page and run:

    tar xf metaview-*-linux-*.tar.gz
    ./metaview-*/metaview --install

`--install` is per-user and needs no root. It copies the binary to `~/.local/bin/metaview` and adds:

- an app menu entry and "Open With" association (`$XDG_DATA_HOME/applications`)
- a right-click script for Nautilus and Nemo ("Scripts > Inspect with MetaView")
- a right-click service menu for Dolphin
- a "MetaView" group in the Nautilus Properties dialog (Nautilus 43 or newer, needs the `nautilus-python` package; run `nautilus -q` afterwards). It is fed by `metaview --dump --summary --json FILE`, which prints only the format-specific details and skips the general file facts and hashes

Thunar and other file managers: use "Open With". `metaview --uninstall` removes everything `--install` created.

To publish a release, do any one of these: push a tag such as `v0.2.0`; create a release with a new `v` tag on the GitHub Releases page; or open the Actions tab, pick the build workflow, choose Run workflow and enter the tag. The workflow attaches the tarballs to the release, creating it if it does not exist.

Release binaries are built on Ubuntu 24.04 and need glibc 2.39 or newer, GTK 4.10+ and libadwaita 1.4+. On older systems, build from source.

## Build

Debian / Ubuntu:

    sudo apt install build-essential pkg-config libgtk-4-dev libadwaita-1-dev cargo

Fedora:

    sudo dnf install gcc pkgconf-pkg-config gtk4-devel libadwaita-devel cargo

Arch:

    sudo pacman -S base-devel gtk4 libadwaita rust

Building needs Rust 1.89 or newer; on older distro toolchains use [rustup](https://rustup.rs).

Then:

    cargo build --release
    ./target/release/metaview --install

## License

GPL-3.0-or-later
