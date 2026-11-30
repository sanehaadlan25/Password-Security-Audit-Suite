from datetime import datetime
import hashlib
import itertools
import math
import os
import re
import string
import time
import streamlit as st

st.set_page_config(
    page_title="Password Cracking & Security Audit Suite",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Password Cracking & Credential Security Audit Suite")
st.caption(
    "Ethical Lab Simulation, Hash Analysis, Brute-Force Benchmarking & Blue"
    " Team Defense"
)
st.divider()

st.sidebar.header("🎯 Target Simulation Inputs")
target_name = st.sidebar.text_input("Target Employee Name", value="Rahul")
dob_year = st.sidebar.text_input("Target Birth Year", value="1998")
sample_pwd = st.sidebar.text_input(
    "Test Password to Audit", value="R@hul1998", type="password"
)
show_pwd = st.sidebar.checkbox("Show Test Password", value=True)
if show_pwd:
  st.sidebar.info(f"Auditing: `{sample_pwd}`")

run_btn = st.sidebar.button(
    "🚀 Run Full Security Audit", type="primary", use_container_width=True
)

if run_btn:
  report_logs = []
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

  st.subheader("1️⃣ Module 1: Custom Dictionary Generator")
  keyboard_patterns = ["qwerty", "asdfgh", "123456", "qwerty123"]
  common_bases = [
      target_name.lower(),
      target_name.capitalize(),
      target_name.upper(),
      "admin",
      "welcome",
      "password",
  ] + keyboard_patterns
  leet_table = str.maketrans(
      {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7"}
  )
  leet_name = target_name.lower().translate(leet_table)
  common_bases.extend([leet_name, leet_name.capitalize()])

  wordlist = set()
  suffixes = ["", dob_year, f"@{dob_year}", "123", "@123", "!", "#2026"]
  for base in common_bases:
    for suffix in suffixes:
      wordlist.add(f"{base}{suffix}")
  sorted_words = sorted(list(wordlist))

  col1, col2 = st.columns(2)
  col1.metric("Total Wordlist Combinations", len(sorted_words))
  col2.write("**Sample Mutated Passwords:**")
  col2.code(", ".join(sorted_words[:10]))
  report_logs.append(
      f"[MODULE 1] Generated {len(sorted_words)} targeted wordlist entries."
  )

  st.subheader("2️⃣ Module 2: Hash Extraction & Algorithm Identifier")
  sha512_sim = hashlib.sha512(sample_pwd.encode()).hexdigest()
  sha256_sim = hashlib.sha256(sample_pwd.encode()).hexdigest()
  ntlm_sim = hashlib.new(
      "ripemd160", sample_pwd.encode("utf-16le")
  ).hexdigest()[:32]

  hash_data = [
      {
          "Source": "Linux (/etc/shadow)",
          "Algorithm": "SHA-512 Crypt ($6$)",
          "Extracted Hash": f"$6$salt${sha512_sim[:45]}...",
      },
      {
          "Source": "Windows (SAM Hive)",
          "Algorithm": "NTLM (32-char Hex)",
          "Extracted Hash": ntlm_sim,
      },
      {
          "Source": "Legacy Web DB",
          "Algorithm": "Unsalted SHA-256",
          "Extracted Hash": sha256_sim,
      },
  ]
  st.table(hash_data)
  report_logs.append(
      "[MODULE 2] Extracted & identified Linux SHA-512, Windows NTLM, and"
      " SHA-256 hashes."
  )

  st.subheader("3️⃣ Module 3: Dictionary & Brute-Force Attack Simulation")
  c1, c2 = st.columns(2)

  start_dict = time.perf_counter()
  cracked = False
  for attempts, word in enumerate(sorted_words, 1):
    if hashlib.sha256(word.encode()).hexdigest() == sha256_sim:
      elapsed = time.perf_counter() - start_dict
      c1.error(
          f"🚨 **Dictionary Attack CRACKED!**\n\nRecovered: `{word}` in"
          f" `{elapsed:.6f}s` ({attempts} attempts)"
      )
      report_logs.append(
          f"[MODULE 3A] Dictionary attack cracked '{word}' in {elapsed:.6f}s."
      )
      cracked = True
      break
  if not cracked:
    c1.success("✅ Password resisted targeted dictionary attack.")
    report_logs.append("[MODULE 3A] Password resisted custom dictionary.")

  short_pin = "b4x"
  target_pin_hash = hashlib.md5(short_pin.encode()).hexdigest()
  charset = string.ascii_lowercase + string.digits
  start_bf = time.perf_counter()
  bf_attempts = 0
  for combo in itertools.product(charset, repeat=3):
    bf_attempts += 1
    if hashlib.md5("".join(combo).encode()).hexdigest() == target_pin_hash:
      elapsed_bf = time.perf_counter() - start_bf
      rate = int(bf_attempts / elapsed_bf) if elapsed_bf > 0 else bf_attempts
      c2.warning(
          f"⚡ **Brute-Force Benchmark (`{short_pin}`)**\n\nCracked in"
          f" `{elapsed_bf:.4f}s` ({bf_attempts:,} attempts @ `~{rate:,}"
          " hashes/sec`)"
      )
      report_logs.append(
          f"[MODULE 3B] Brute-force benchmark speed: ~{rate:,} hashes/sec."
      )
      break

  st.subheader("4️⃣ Module 4: Password Strength & Entropy Analyzer")
  pool = 0
  if re.search(r"[a-z]", sample_pwd):
    pool += 26
  if re.search(r"[A-Z]", sample_pwd):
    pool += 26
  if re.search(r"[0-9]", sample_pwd):
    pool += 10
  if re.search(r"[" + re.escape(string.punctuation) + r"]", sample_pwd):
    pool += len(string.punctuation)

  entropy = len(sample_pwd) * math.log2(pool) if pool > 0 else 0
  gpu_speed = 10_000_000_000
  sec_to_crack = ((pool ** len(sample_pwd)) / 2) / gpu_speed if pool > 0 else 0

  m1, m2, m3 = st.columns(3)
  m1.metric("Shannon Entropy", f"{entropy:.2f} bits")
  m2.metric("Character Pool Size", f"{pool} chars")
  m3.metric(
      "Est. GPU Crack Time",
      f"{sec_to_crack:.4f} sec"
      if sec_to_crack < 60
      else f"{sec_to_crack/86400:.2f} days",
  )

  if sample_pwd in sorted_words or entropy < 50:
    st.error(
        "Verdict: **CRITICAL / WEAK** — Susceptible to dictionary & offline"
        " GPU cracking."
    )
    report_logs.append(
        f"[MODULE 4] Entropy: {entropy:.2f} bits | Verdict: CRITICAL/WEAK."
    )
  else:
    st.success("Verdict: **STRONG** — Meets enterprise complexity standards.")
    report_logs.append(
        f"[MODULE 4] Entropy: {entropy:.2f} bits | Verdict: STRONG."
    )

  st.subheader("5️⃣ Module 5: Blue Team Defense (Salting + PBKDF2)")
  salt = os.urandom(16)
  derived_key = hashlib.pbkdf2_hmac(
      "sha256", sample_pwd.encode(), salt, 600_000
  )
  st.info(
      f"**OWASP Compliant Storage:** `PBKDF2-HMAC-SHA256` (600,000"
      f" iterations)\n\n**128-bit Random Salt:** `{salt.hex()}`\n\n**Secure"
      f" Derived Hash:** `{derived_key.hex()}`"
  )
  report_logs.append(
      "[MODULE 5] Verified PBKDF2-HMAC-SHA256 with random salting."
  )

  st.subheader("6️⃣ Module 6: Download Security Audit Report")
  report_text = (
      "=== CREDENTIAL SECURITY AUDIT REPORT ===\n"
      f"Timestamp: {timestamp}\nTarget: {target_name}\n\n"
      + "\n".join(report_logs)
  )
  st.download_button(
      "📥 Download Final Audit Report (.txt)",
      data=report_text,
      file_name="Security_Audit_Report.txt",
  )
else:
  st.info(
      "👈 Left sidebar mein Target Details bharein aur **'Run Full Security"
      " Audit'** par click karein."
  )
