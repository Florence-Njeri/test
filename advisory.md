# Security Advisory — PingFederate: XXE in XML decryption sink, and encoding bypass of the DTD-rejection control

**Reporter:** _[your name / handle]_
**Date:** 2026-12-24
**Vendor:** Ping Identity
**Product:** PingFederate
**Affected version:** _[fill in — see "Environment" below]_
**Test JVM:** container OpenJDK 11.0.9.1
**Status:** Private disclosure to Ping Identity PSIRT. Not published.

---

## Summary

Two related issues in PingFederate's XML handling:

**Finding 1 (high) — XML External Entity (XXE) processing in an unhardened `DocumentBuilderFactory` sink.** `org.sourceid.common.XmlEncryption` builds a JAXP `DocumentBuilder` with no hardening (`DocumentBuilderFactory.newInstance()` → `setNamespaceAware(true)` → `newDocumentBuilder()`, and nothing else). Replicating that exact pattern on PingFederate's own runtime (inside the container, on its JVM and classpath) yields **arbitrary local file disclosure** and **server-side request forgery (SSRF)** via external entities and external DTDs. `XmlEncryption` processes inbound encrypted SAML XML, which is attacker-supplied and handled before trust is established.

**Finding 2 (medium) — encoding bypass of the DTD-rejection control + entity-expansion DoS.** `com.pingidentity.common.util.xml.XmlBeansUtil.preParsingValidation` rejects messages containing `<!DOCTYPE`, but on the `parse(InputStream)` path the check runs against a forced-UTF-8 decode while the parser consumes the raw bytes. A UTF-16-encoded document slips a DOCTYPE past the check. External entities are suppressed on this XMLBeans path, but internal entity expansion is enabled, so the practical impact here is entity-expansion denial of service.

---

## Finding 1 — XXE in the unhardened JAXP sink

### Affected component
- `org.sourceid.common.XmlEncryption` (inbound SAML decryption).
- Same unhardened pattern also present in `com.pingidentity.common.util.xml.XmlBeansUtil.newDomNode(XmlObject)`, and candidate sinks `com.pingidentity.configservice.impl.JaxbXmlLoader` and others that call `DocumentBuilderFactory` directly.

### Root cause
`XmlEncryption`'s parser setup, from `javap -p -c` of the runtime class:

```
DocumentBuilderFactory.newInstance()
setNamespaceAware(true)
newDocumentBuilder()
```

No `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`, no `external-general-entities`/`external-parameter-entities` = false, no `FEATURE_SECURE_PROCESSING`, no `setExpandEntityReferences(false)`, no `EntityResolver`. The JAXP parser therefore processes DOCTYPEs and resolves external entities by default.

### Proof of concept (benign, run on the product runtime)

Harness replicating the exact pattern (`DocumentBuilderFactory.newInstance()` + `setNamespaceAware(true)`), parsing a document whose external entity points at a local file, then reading the file's bytes back out of the parsed DOM:

```java
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
f.setNamespaceAware(true);                 // identical to XmlEncryption / newDomNode
DocumentBuilder b = f.newDocumentBuilder();
Document d = b.parse(/* <!DOCTYPE foo [ <!ENTITY x SYSTEM "file:///etc/hostname"> ]><foo>&x;</foo> */);
System.out.println(d.getDocumentElement().getTextContent());
```

Compiled to Java 11 and executed **inside the PingFederate container** (`docker exec`, container JVM OpenJDK 11.0.9.1, container classpath `/opt/server/server/default/lib/*`):

```
[planted marker]       FILE READ -> <foo> = XXE_MARKER_8841_SECRET
[system /etc/hostname] FILE READ -> <foo> = 771aa6d39945          # == the container ID
```

Both a planted marker file and a pre-existing system file were disclosed in-band on the product's own runtime. A SYSTEM id of `http://…/` instead of `file://` produces an outbound request (SSRF); confirmed separately against a local listener (external DTD, external general entity, and external parameter entity all fetched, in UTF-8 and UTF-16).

### Impact
- **Arbitrary local file disclosure** (e.g. configuration, key material, credentials on disk).
- **SSRF** to internal/arbitrary hosts via `SYSTEM` URLs, including OOB exfiltration via external DTD + parameter entities.
- `XmlEncryption` handles inbound encrypted SAML before trust, so the realistic attack is an unauthenticated SAML message carrying a crafted DOCTYPE.
- **Suggested CVSS v3.1 (provisional):** `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L` ≈ **8.2 (High)**; vendor to finalise against exact reachability.

### What is confirmed vs. inferred (please read before triaging)
- **Confirmed (bytecode):** `XmlEncryption` uses an unhardened `DocumentBuilderFactory`.
- **Confirmed (runtime PoC):** that pattern reads arbitrary files and performs SSRF on PingFederate's own container JVM/classpath.
- **Inferred, not dynamically fired:** that `XmlEncryption`'s decrypt method feeds attacker-controlled inbound bytes into that factory. This is indicated by the class's role; we deliberately did **not** fire an end-to-end crafted SAML payload at the live `:9031` endpoint. Recommend the vendor confirm the dataflow from the SAML decryption entry point to this parser.

---

## Finding 2 — UTF-16 bypass of the DTD-rejection control (+ DoS)

### Affected component
`com.pingidentity.common.util.xml.XmlBeansUtil.parse(InputStream, Class)`. `parse(String, Class)` is **not** affected (validator and parser see the same characters).

### Root cause
```java
xmlString = new String(buff, StandardCharsets.UTF_8);   // validated representation
XmlBeansUtil.preParsingValidation(xmlString);            // DTD check on the UTF-8 string
XmlObject.Factory.parse(new ByteArrayInputStream(buff)); // parser consumes the RAW bytes
```
`preParsingValidation` scans for a literal ASCII `<!DOCTYPE`. A UTF-16-encoded document contains no contiguous ASCII `<!DOCTYPE`, so the check passes; the parser then honours the declared UTF-16 and parses the DTD. (Bytecode confirms the split: validation on local var 2, the UTF-8 string; parse on local var 4, the raw byte array.)

### Proof of concept (observed, via the real method)
```
UTF-8                  : rejected  (XmlException: The XML message contains a DTD and is rejected.)
UTF-16                 : ACCEPTED  (guard did NOT reject the DOCTYPE)
UTF-16 internal-entity : ACCEPTED, entity EXPANDED  ->  <foo>ENTITY_EXPANDED_OK</foo>
```

### Impact
- The documented DTD-rejection control does not hold for non-UTF-8 input.
- Internal entity expansion is enabled → **entity-expansion DoS** (billion-laughs-style) is viable on this path. Whether an expansion cap limits it is unconfirmed.
- **External** entity resolution is **suppressed on the XMLBeans/`Factory.parse` path** (verified: no outbound fetch for external general/parameter entities or external DTD on a self-test-verified listener). So this path is DoS, not file-read. (Note: the underlying Piccolo engine *does* resolve external entities when driven directly — `fExternalGeneralEntities`/`fExternalParameterEntities` default true — which is why the separate JAXP sink in Finding 1 is exploitable.)
- **Suggested CVSS v3.1 (provisional):** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L–H` depending on the expansion cap.

---

## Remediation (both findings)

1. **Harden every XML parser that can see untrusted input**, at the parser rather than via string sniffing:
   - JAXP (`DocumentBuilderFactory`, used by `XmlEncryption`, `newDomNode`, `JaxbXmlLoader`): set `disallow-doctype-decl` = true; `external-general-entities` = false; `external-parameter-entities` = false; `http://apache.org/xml/features/nonvalidating/load-external-dtd` = false; `FEATURE_SECURE_PROCESSING` = true; `setXIncludeAware(false)`; `setExpandEntityReferences(false)`.
   - XMLBeans: load via a hardened `XMLReader`/`XmlOptions` with DTD loading disabled, rather than relying on `preParsingValidation`.
2. **Fix the validation/parse mismatch (Finding 2):** validate the same artifact the parser consumes — decode per the declared/detected encoding before the DTD check, or (preferably) disable DOCTYPE at the parser so the string check is unnecessary.
3. **Enforce an entity-expansion limit** wherever untrusted XML is parsed.
4. Audit the other direct `DocumentBuilderFactory` / `XmlObject$Factory` sinks for the same pattern: `XmlSignatureVerifier`, `DsigUtil`, `XmlCryptoProcessor`, `MetadataValidator`, `ImportingMetadataDir`, `MetadataUpdateTaskHelper`, `PingOneMetadataSource`.

---

## Environment / reproduction notes
- Container: `pingidentity/pingfederate` (`docker ps` id `771aa6d39945`), listeners `127.0.0.1:9031`, `127.0.0.1:9999`. Container JVM OpenJDK 11.0.9.1.
- PoCs compiled on host with `javac --release 11`, class copied in via `docker cp`, executed with the container's `java` against `/opt/server/server/default/lib/*`.
- Record exact product version/patch for the report (version file under the install root).
- PoC harnesses (`TestFileRead`, `TestResolve`, the `XmlBeansUtil` guard tests) available to the vendor on request.

## Disclosure
Reported privately to Ping Identity PSIRT on _[date]_. Coordinated disclosure requested; no public disclosure pending vendor remediation / agreed timeline.
