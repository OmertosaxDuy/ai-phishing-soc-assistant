# AI Phishing SOC Assistant

Ứng dụng Streamlit hỗ trợ SOC analyst phân tích email `.eml`, đối chiếu chỉ báo phishing và lưu hồ sơ điều tra. Bộ luật tính điểm rủi ro. AI chạy cục bộ qua Ollama để giải thích bằng chứng và đề xuất verdict cho analyst xem xét.

## Chức năng

- Trích xuất header, URL, domain, địa chỉ IP và SHA-256 của tệp đính kèm.
- Chấm điểm rủi ro bằng các luật phát hiện và đối chiếu mã ứng viên MITRE ATT&CK với bằng chứng.
- Tra tối đa bốn domain đã chọn mỗi lượt bằng VirusTotal. Kết quả phân biệt người gửi, Reply-To, Return-Path, domain hiển thị và domain đích của link.
- Hiển thị riêng cảnh báo khi VirusTotal gắn cờ domain đích, kể cả khi chưa chạy AI.
- Phân tích qua `qwen3:4b`, xuất JSON, lưu hồ sơ SQLite và tải PDF từ hồ sơ đã lưu.

## Cài đặt trên Windows

Các lệnh dưới đây dùng PowerShell 7. Dự án được kiểm tra với Python 3.14.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Để dùng tính năng AI, cài và mở Ollama trên máy rồi tải model:

```powershell
ollama pull qwen3:4b
ollama list
```

Ứng dụng gọi Ollama tại `http://127.0.0.1:11434`. Nếu Ollama chưa chạy, có thể chạy `ollama serve` trong một cửa sổ PowerShell riêng.

VirusTotal là tùy chọn. Để bật tra cứu, nhập API key vào phiên PowerShell sẽ chạy Streamlit:

```powershell
$env:VIRUSTOTAL_API_KEY = Read-Host 'VirusTotal API key' -MaskInput
```

Chỉ chọn domain công khai được phép chia sẻ. VirusTotal nhận các domain đã chọn và có thể thêm chúng vào bộ dữ liệu chung. [Tài liệu VirusTotal](https://docs.virustotal.com/reference/domain-info)

Khởi động ứng dụng:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Mở địa chỉ Streamlit in trong terminal, thường là `http://localhost:8501`. Nếu cổng đó đang bận, thêm `--server.port 8502` vào lệnh trên.

## Demo

1. Vào **Investigation** và tải `data/samples/phishing_01.eml`. Điểm dự kiến là **45/100 – Medium**, với ba phát hiện `R001`, `R002` và `R003`.
2. Trong **Threat Intelligence**, chọn các domain cần xem và bấm **Check Selected Domains**. Với email mẫu này, domain `.example` sẽ hiện `invalid` vì lượt tra cứu được bỏ qua.
3. Bấm **Analyze with AI** để xem verdict, độ tin cậy và bằng chứng của model. Phần **MITRE ATT&CK Candidates** của bộ luật ghi `T1566.002` với `R001` và `R003` làm bằng chứng. Dùng **Download Investigation JSON** để xuất kết quả.
4. Bấm **Save Investigation as Case**. Vào **Case Management**, chọn hồ sơ, chuyển từ **Open** qua **In Progress** đến **Resolved**, rồi bấm **Download Case PDF**.
5. Tải `data/samples/legitimate_01.eml` để đối chiếu. Mẫu này có điểm **0/100**, danh sách ứng viên MITRE trống và trường `ai_analysis` trong JSON là `null` trước khi chạy AI cho email mới.

SQLite lưu hồ sơ điều tra tại `data/cases.sqlite3`. File này và `.env` được Git bỏ qua. PDF lấy kết quả điều tra từ bản chụp lúc lưu hồ sơ và hiển thị trạng thái hồ sơ hiện tại.

## Kiểm thử

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
git diff --check
```

Các test tự động dùng phản hồi mô phỏng ở những chỗ gọi Ollama và VirusTotal, nên chạy được khi hai dịch vụ này chưa được cấu hình.
