# PTT-Format

PTT (Position Template Text)

PTT (Position Template Text) is a lightweight, self-describing, UTF-8 text serialization format and container designed for fast random access, built-in type validation, and long-term data readability without external schema files.
🌐 Българска версия (README.bg.md)

Core Architecture

PTT combines the schema-driven efficiency of binary serializers with the 20-year human readability of plain UTF-8 text. It is built upon three foundational pillars:
1. Position (Random Access Indexing): Every PTT file begins with a header index mapping object names to exact relative character offsets (UTF-16 code units, formatted as ObjectName-Offset). Parsers can jump directly to a specific object without reading or parsing the entire file.
2. Template (Self-Describing Schema): Instead of repeating field names for every record (as in JSON or XML) or relying on external schema files (.proto, .xsd), each data block carries its own type definition ([TEMPLATE:Field(Type) ...]) directly ahead of its payload.
3. Text (Collision-Free UTF-8 Stream): Data is stored as a continuous UTF-8 stream separated by non-printable ASCII control characters (STX, ETX, ESC, FS, GS, RS). Because these characters cannot be accidentally typed via standard keyboard input, text fields can safely contain commas, quotes, colons, or newlines without breaking the structure.

File Structure Overview

A standard PTT container consists of four sequential sections:
1. Header Index (\x02 ... \x03): Key-value pairs of object names and their relative offsets, followed by the base data offset (\x1D ... \x1E).
2. Data Blocks ([TEMPLATE:...][...]):
	• Header: [TEMPLATE:Name(String)\x1BValue(Double)\x1B...]
	• Payload: Records separated by \x1C (File Separator) and fields separated by \x1B (Escape), with nested objects supported recursively.
3. Platform Metadata (Platform): Identifies the runtime environment formatting rules (e.g., NET_Framework_4.x) for consistent parsing of dates and decimal separators.
4. Integrity Seal (\x1E[HASH:...]): A cryptographic SHA-256 checksum calculated over the entire preceding byte stream to detect any unauthorized modification.
5. Dates are serialized in ISO 8601 format and floating-point numbers use culture-invariant decimal points (.) for cross-platform compatibility.

Control Characters Reference


Hex	ASCII Name	Role in PTT
0x02
	STX (Start of Text)	Marks the beginning of the Header Index.
0x03
	ETX (End of Text)	Marks the end of the Header Index.
0x1D
	GS (Group Separator)	Precedes the base offset value where data blocks begin.
0x1E
	RS (Record Separator)	Separates major structural sections (Header, Payload, Hash, Signatures).
0x1C
	FS (File Separator)	Separates individual records/rows within a collection.
0x1B
	ESC (Escape)	Separates individual fields within a template or record.


Reference Implementation (UniversalProtocolEngine)

This repository includes the reference .NET library (UniversalProtocolEngine), providing:
• Static Object Serialization: Maps C# classes and collections to PTT streams.
• Forward & Backward Compatibility: Missing fields in target classes remain default/empty; extra fields in the file are safely ignored without throwing exceptions.
• Dynamic Object Reader (ReadDynamicObjectFromFile): Reconstructs arbitrary nested structures into Dictionary<string, object> and List<object> purely from the file's embedded templates—even without access to the original class definitions.

Roadmap

• [x] Core positional serialization and offset indexing
• [x] Embedded [TEMPLATE:...] type mapping (C#, Java, and Delphi type aliases)
• [x] Recursive dynamic reader without compile-time models
• [x] SHA-256 integrity verification ([HASH:...])
• [ ] Cascaded Qualified Electronic Signatures (QES / [SIG:...]) append-only chain (In progress)

Ecosystem & Practical Applications

• PTT-Metrology / DCC: Application of the PTT container for primary calibration protocols and machine-readable Digital Calibration Certificates (ISO/IEC 17025) using BIPM/D-SI semantic anchors.

Author & License

Created by Tsvetomir Petkov. Released under the MIT License.
