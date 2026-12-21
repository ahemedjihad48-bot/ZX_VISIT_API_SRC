<details>
<summary><b>✨ Sample JSON Response</b></summary>
{
  "status": "success",
  "uid": 10609031393,
  "region": "BD",
  "nickname": "ZX_JIHAD",
  "level": 68,
  "likes": 14250,
  "target_visits": 10000,
  "visits_sent": 10000,
  "accounts_used": 100,
  "time_taken_sec": 108.42
}

</details>
<img width="100%" src="https://capsule-render.vercel.app/api?type=rect&color=0:EC4899,50:7C3AED,100:06B6D4&height=3" alt="Divider"/>
🌌 Why This Engine Hits Real Visits
| ✨ Feature | ⚡ How It Works |
|---|---|
| 🎯 Auto Region Lock | Probes target UID first and auto-selects BD / Global (token_bd.json) or IND (ind.json). |
| 🛡️ Anti-Drop Pacing | 1 worker per JWT with 1.05s cooldown + fresh X-GA-SV timestamps so Garena counts every hit. |
| ✅ Verified Counting | Only counts HTTP 200 with valid Protobuf body (>= 32 bytes) and auto-drops dead 401/403 tokens. |
| ⏱️ 4H GitHub Auto-Sync | .github/workflows/refresh_tokens.yml refreshes & pushes token_bd.json + ind.json every 4 hours. |
🚀 Quick Start (Termux / VPS)
pip install -r requirements.txt
# Put uid:pass in Account_bd.txt (BD) & Account_ind.txt (IND)
python token_manager.py --force
python app.py

⚙️ 4H GitHub Workflow Setup
 * Push all files + .github/workflows/refresh_tokens.yml to GitHub.
 * Settings → Actions → General → Workflow permissions → Select Read and write permissions → Save.
 * Actions → ⚡ ZX Auto Token Refresh (4H) → Run workflow — done!
<div align="center">
💜 Follow & Grab VIP Tools 💙
<a href="https://t.me/jihad_x_leaker" target="_blank">
<img src="https://img.shields.io/badge/JOIN%20CHANNEL-t.me%2Fjihad__x__leaker-2563EB?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram"/>
</a>
 
<a href="https://vplink.in/zxaccgenvip" target="_blank">
<img src="https://img.shields.io/badge/VIP%20GUEST%20GEN-vplink.in%2Fzxaccgenvip-9333EA?style=for-the-badge&logo=rocket&logoColor=white" alt="VIP Guest Gen"/>
</a>
<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:06B6D4,28:2563EB,58:9333EA,82:EC4899,100:1E003E&height=115&section=footer&text=ZX%20JIHAD%20%E2%80%A2%20OB56%20VIP%20EDITION&fontSize=22&fontColor=FFFFFF&fontAlignY=72" alt="Footer"/>
</div>
'''
with open("README.md", "w", encoding="utf-8") as f:
f.write(readme_md)
assert "https://t.me/jihad_x_leaker" in readme_md
assert "https://vplink.in/zxaccgenvip" in readme_md
print("Updated README.md! Lines:", len(readme_md.splitlines()))

```text?code_stdout&code_event_index=1
Updated README.md! Lines: 129


আরও বেশি কালারফুল আর ক্লিন করে README.md আপডেট করে দেওয়া হয়েছে:
 * রিচ নিয়ন কালার থিম: ডিপ পার্পল (#1E003E), ইলেকট্রিক বেগুনি (#9333EA), রয়্যাল ব্লু (#2563EB), নিয়ন সায়ান (#06B6D4), আর ম্যাজেন্টা/পিংক (#EC4899) গ্র্যাডিয়েন্ট ওয়েভ হেডার, ফুটার ও নিয়ন ডিভাইডার দেওয়া হয়েছে।
 * ছোট ও ক্লিয়ার API সেকশন: প্রতিটা এন্ডপয়েন্টের পাশে আলাদা রঙের GET ব্যাজ দিয়ে একদম শর্ট ও পরিষ্কারভাবে সব বুঝিয়ে দেওয়া হয়েছে (/, /send-visit?uid=..., &bg=1, /status?job_id=..., /refresh) এবং অপশনাল প্যারামিটারগুলো এক লাইনে সাজানো।
 * হাইলাইটেড লিংক বাটন: তোমার টেলিগ্রাম চ্যানেল ([https://t.me/jihad_x_leaker](https://t.me/jihad_x_leaker)) ও VIP Guest Account Gen ([https://vplink.in/zxaccgenvip](https://vplink.in/zxaccgenvip)) বাটনগুলো উপরে, Official Links টেবিলে, আর নিচে সুন্দরভাবে বসানো আছে।
ডাউনলোড করে সরাসরি রিপোর রুট ফোল্ডারে রিপ্লেস করে দাও।
