# 12 Days of Cryptmas II

**NORTH POLE SECURITY DIRECTORATE: FESTIVE LLAMA DIVISION**  
**Incident NP-12: The Christmas Key Incident**  
*Status: Unresolved. Distribution authorized to outside cryptanalysts.*

## Incident briefing

At 03:17 North Pole Standard Time, the Christmas delivery network lost access to its master encryption key.

The incident response team has reconstructed the broad sequence of events. The key material was divided into twelve protected packages and scattered across the network. Twelve messages, documents, and artifacts appear to contain the information needed to recover them. Unfortunately, the departments responsible for those artifacts range from *eccentric* to *actively concerning* in their approach to information security.

The Directorate has exhausted its internal expertise. This should not have taken long, but someone appointed an elf who thinks that the number 4 is an appropriate private key for a globally trusted root certificate authority.

We are therefore opening the case to independent investigators.

### Your assignment

Solve twelve cryptographic challenges, recover twelve binary fragments, reconstruct the missing private key, and decrypt the final file. Whatever is inside is currently classified as essential to Christmas continuity. **Santa might not come at all this year if you fail.**

Neither the Directorate nor the camelids it employs make any promises about whether its classification system is sensible.

## The twelve case files

Each directory in `challenges/` contains a separate piece of evidence. They can be tackled **in any order**; there is no daily release schedule and no requirement to solve them sequentially.

| Case | Title |
|---|---|
| 01 | The First Gift |
| 02 | Signals in the Snow |
| 03 | The Coordinate System |
| 04 | Thirty-Two Flavors |
| 05 | Hidden in Plain Sight |
| 06 | The Spartan Dispatch |
| 07 | A Matrix of Secrets |
| 08 | The Missing Page |
| 09 | The Picture That Lied |
| 10 | A Weak Foundation |
| 11 | Pieces of a Secret |
| 12 | The Final Handshake |

Each solution reveals a sentence in this format:

```text
BIN <NUMBER> UNLOCKS WITH KEY <SIX WORDS>
```

`<NUMBER>` is written as an English word, from `ONE` through `TWELVE`. The six key words are uppercase. **The day number and bin number are not necessarily the same.**

## Recovering the fragments

When you've solved a case, locate the named file in `bins/`. Remove spaces from the six-word key, retain the uppercase ASCII letters, and XOR those bytes repeatedly against the `.bin` file. The output is a binary fragment named for the **bin**, not the day: `01.part`, `02.part`, and so on.

A helper is provided for the mechanical work. It does **not** solve the case files for you.

```sh
python helpers/cryptmas_solve.py recover \
  --bins-dir bins \
  --answer 'BIN <NUMBER> UNLOCKS WITH KEY <SIX WORDS>' \
  --parts-dir parts
```

Replace the angle-bracket placeholders with your recovered answer. Do not enter the template literally. The result is binary; it is not supposed to look like readable text.

Use `sha256sums.txt` to check each recovered fragment. From the directory containing the `.part` files and a copy of the checksum file:

```sh
sha256sum -c sha256sums.txt
```

A matching hash verifies that fragment. It does not tell you how to solve the remaining cases. On macOS, `shasum -a 256 01.part` computes a comparable digest; on Windows, PowerShell's `Get-FileHash 01.part -Algorithm SHA256` does the same.

## Restoring the key

Each recovered fragment contains part of the information needed to restore the original private key. Once all twelve fragments are present, the supplied helper combines them and reconstructs the key. You can reverse engineer it if you'd rather do it yourself, but the helper is provided for convenience.

Once all twelve numbered `.part` files have been recovered:

```sh
python helpers/cryptmas_solve.py finalize \
  --parts-dir parts \
  --output private-key.pgp
```

You now have an OpenPGP private key. Import it into a **separate GnuPG home** so the incident response doesn't become an incident of its own:

```sh
mkdir cryptmas-gnupg
chmod 700 cryptmas-gnupg  # Linux/macOS only

gpg --homedir cryptmas-gnupg --import private-key.pgp
gpg --homedir cryptmas-gnupg --output completed.png --decrypt final.png.gpg
```

The included `public-key.asc` is available for inspection. You don't need to import it separately to decrypt with the recovered private key.

## Tools and ground rules

You'll need Python 3.10+ and the `cryptography` package for the helper:

```sh
python -m pip install cryptography
```

You'll also need GnuPG for the final decryption. You may use scripts, ordinary cryptographic tools, research, teamwork, or AI assistance (but you'll have more fun without the AI). There is no online scoreboard and no need to upload your answers anywhere. **You are encouraged, however, to share the final decrypted image with your friends and family (tag [@HimugLamuh](https://x.com/himuglamuh) on X).**

Some cases are welcoming. Others were designed by people who were clearly having a bad day and have decided to take it out on you. The Directorate offers no official difficulty ratings.

**Twelve case files. Twelve recovered fragments. One Christmas emergency.**

*North Pole Security Directorate*  
*“We have reviewed the situation and would prefer not to discuss our security budget.”*

# Merry Cryptmas!

> [!NOTE]
> I've posted walkthroughs for each daily case on X: [https://x.com/HimugLamuh/status/2132506522160885835](https://x.com/HimugLamuh/status/2132506522160885835). They have spoilers, so avoid them if you want to solve the cases yourself. The walkthroughs don't, however, include the actual answers, so you'll still need to do the work to recover the fragments and restore the key.
