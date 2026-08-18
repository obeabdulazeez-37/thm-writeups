# Hacker Holiday, Day 4: Byte Lotus Hotel

- **Platform:** TryHackMe
- **Category:** Forensics / Network Forensics / Cryptography
- **Difficulty:** Easy
- **Points:** 60
- **Tools:** Wireshark, CyberChef

## Scenario

The room's Concierge Briefing described tiny, unusually regular packets leaving the hotel's guest network. It described this as the data equivalent of a hotel towel smuggled out every night. A short packet capture (traffic.pcap) from the guest network was provided, said to contain a hidden, looping process not tied to any legitimate hotel service.

A supplementary in room hint, a social post from @0xMia, added a technical clue. A laptop was pinging a :8080 address every second, with request headers that "aren't a real app," along with a mention of "crypto." That combination of a fixed unusual port, a regular interval, and non standard headers was the first real lead into what to look for in the capture.

## Objective

Per the room's itinerary, three things were required.
1. Analyze the provided capture for a covert communication channel
2. Identify where the exfiltrated data was being hidden and reassemble it
3. Decode the recovered data and submit the flag

## Approach

### 1. Initial recon

![Room overview](images/01-room-overview.png)

The room page confirmed the category (Forensics), the task list, and gave access to the task files through the Download Task Files button.

![Itinerary and hints](images/02-itinerary-and-hints.png)

The itinerary made the three part objective explicit. The @0xMia post supplied the key technical detail carried into the rest of the investigation: traffic to port 8080, at regular intervals, with headers that looked artificial.

### 2. Extracting the capture

![Extracted task files](images/03-extracted-task-files.png)

The downloaded zip was extracted locally, producing traffic.pcapng, the capture referenced in the briefing.

### 3. Loading and filtering the capture

![Wireshark, pcap loaded](images/04-wireshark-pcap-loaded.png)

Opening the file in Wireshark showed 1,348 packets, too many to review individually. The early packets in the list were loopback (127.0.0.1 to 127.0.0.1) TCP resets, which Wireshark highlights in red by default. These were noise, not part of the actual guest network traffic, and were ignored.

Since the itinerary and the @0xMia hint both pointed toward a web based channel, an http display filter was applied to cut the capture down to only HTTP traffic.

![HTTP filter applied](images/05-http-filter-applied.png)

This immediately surfaced a GET /temp/updates.py HTTP/1.1 request, a Python file being requested over plain HTTP, which stood out as worth investigating further.

### 4. Following the stream

![Right click menu, choosing Follow HTTP Stream](images/06-http-filter-applied.png)

Right clicking that GET request opened the context menu shown above. Under Follow, two options are available, HTTP Stream and TCP Stream. HTTP Stream was chosen deliberately here, since it parses the raw bytes into readable HTTP structure, while TCP Stream would show the same data as unparsed raw bytes including framing. Selecting HTTP Stream reconstructed the full request and response exchange, and automatically applied a tcp.stream eq 5 filter behind the scenes. Wireshark identifies HTTP Streams by the underlying TCP connection carrying them, since HTTP itself has no separate stream identifier. It rides on top of TCP.

![HTTP stream followed, annotated](images/07-http-stream-followed.png)

The response body contained full Python source. Here is the reasoning behind each numbered callout above.

1. **Content Type: text/x-python.** The server explicitly declared the response body as Python source, before any code was even read. This was the first confirmation of what kind of payload was being served.
2. **Imports.** from pynput import keyboard is a keystroke capture library, immediately suggesting this script functions as a keylogger. base64 and requests hinted at how captured data would later be encoded and transmitted.
3. **C2_URL.** A hardcoded command and control address, http://byte-lotus-hotel.thm:8080/. The port (8080) matched the port flagged in @0xMia's hint from image 02, confirming this was the same suspicious traffic being described.
4. **getkey().** Builds an encryption key by concatenating two hardcoded string fragments, p1 and p2, giving a key of "H0t31St@ff0Nly" + "K3epS3cr3t!".
5. **xor().** A standard repeating key XOR function. key[i % len(key)] means the key cycles once it runs out, so a longer message would normally be encrypted against the full key, one character at a time in sequence.
6. **Request headers.** Inside sendltr(), each captured character is XOR encrypted, then base64 encoded, then smuggled out inside a Cookie header (hotel_sess_state={b64_string}) disguised as an ordinary session cookie, and sent to the C2 URL.

Reading these six pieces together in order gave the full picture. A keylogger captures each keystroke, encrypts it with a two part XOR key, base64 encodes the result, and exfiltrates it one character at a time inside what looks like a normal HTTP session cookie. This is the covert communication channel the room's objective described.

**A closer look at the XOR key bug.** sendltr(character) is called once per keystroke, meaning raw_bytes passed into xor() is always exactly 1 byte long. Inside xor(), the index i comes from enumerate(data), and since data is only ever 1 byte, i is always 0. That means key[i % len(key)] always resolves to key[0], the very first character of the full key string, 'H'. In other words, because the script encrypts one keystroke at a time instead of the captured string as a whole, the XOR key never advances past its first character. Every exfiltrated character is XORed against 'H' alone, and the rest of the defined key (0t31St@ff0Nly + K3epS3cr3t!) is never actually used. This is why the correct CyberChef XOR key for decoding is just H, not the full concatenated string getkey() returns.

### 5. Isolating the exfiltration traffic

![Cookie filter applied](images/08-cookie-filter.png)

With the exfiltration mechanism identified from the source code, the capture was filtered again. This time the filter was http.cookie contains hotel_sess_state, narrowing 1,348 packets down to just 30 requests that actually carried the exfiltrated data. Each matching request's Cookie header held one small, base64 encoded, XOR encrypted fragment (for example hotel_sess_state=HA==), consistent with sendltr() sending one encrypted character per request, exactly as seen in the source. Reviewing the 30 requests in sequence and extracting each hotel_sess_state value reassembled the full encoded string, reversing the same one character at a time process the keylogger used to exfiltrate it.

### 6. Decoding in CyberChef

![CyberChef, From Base64 applied](images/09-cyber-chef-from-base64.png)

With the full encoded string reassembled from the filtered requests, decoding was done in CyberChef using two recipe steps, applied in the reverse order of how the script encoded the data.

1. **From Base64.** Reverses the base64 encoding applied in sendltr(). At this stage the output was still unreadable, since the underlying bytes were still XOR encrypted.

![CyberChef, XOR with recovered key](images/10-cyber-chef-xor-key.png)

2. **XOR.** Applies the single byte key H (see the closer look note in step 4 above; the key never advances past its first character due to how sendltr() calls xor() one character at a time) against the base64 decoded bytes, reversing the encryption step.

Running the reassembled string through both steps reproduced, in reverse, exactly what the malware script did going forward. Encode then encrypt became decode then decrypt, recovering the original plaintext keystrokes.

### 7. Flag recovery

![Flag submitted](images/11-flag.png)

Decoding the reassembled data in CyberChef recovered the flag, which was submitted to complete the room.

## Key Finding

The covert communication channel was a Python based keylogger (updates.py) served over plain HTTP and disguised as a routine file update. It used pynput to capture keystrokes, XOR encrypted each character (though a call pattern bug meant only the key's first byte was ever actually used), base64 encoded the result, and exfiltrated it inside an HTTP Cookie header sent to a hardcoded C2 address on port 8080. This blended in with ordinary looking web traffic rather than using an obviously suspicious protocol.

## Lessons Learned

- Attackers can exfiltrate data through completely mundane looking channels. An HTTP cookie header is easy to overlook precisely because it's expected in almost every web request.
- Combining a small number of distinct signals (an unusual port from a social hint, a .py file served with text/x-python, a hardcoded C2 URL, and unfamiliar header naming) built a much stronger picture than any single one would have alone.
- Wireshark's Follow HTTP Stream is a fast way to move from filtered packet metadata to full application layer content, but it's worth remembering it's really following the underlying TCP stream, not something HTTP specific.
- XOR encryption with a short, reused key is weak once the key (or a way to derive it) is recovered from source code. That's exactly what happened here.
- Reading the exact call pattern of a function, not just its definition, matters. xor() was written to support a full repeating key, but calling it one byte at a time from sendltr() meant the key never advanced past its first character. This was a subtle implementation bug that made decoding simpler than the code's design intended.
