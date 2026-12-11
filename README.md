# Topic 06 — DevSecOps CI/CD Pipeline with Python Security Policy Engine

Ứng dụng Flask và pipeline phòng thủ cho lab học phần. Nhóm 4 thành viên triển khai trong 4 ngày. Bốn scanner tạo báo cáo thật. Python engine chuẩn hóa, gộp cảnh báo trùng, xét policy và xuất quyết định trước khi đóng gói image.

## Phân công

| Người | Code và test sở hữu |
| --- | --- |
| TV1 | app/, Dockerfile, .dockerignore, .env.example, scripts/demo_state.py, scripts/check_app.py, tests/test_app.py, reporting.py, tests/test_reporting.py |
| TV2 | security_engine/models.py, security_engine/parsers/__init__.py, tests/test_parsers.py |
| TV3 | security_engine/__init__.py, __main__.py, engine.py, dedupe.py, policy.py, policy.yaml, pyproject.toml, tests/test_policy.py |
| TV4 | scripts/scan.py, scripts/install_scanners.py, .gitleaks.toml, .gitignore, workflow, tests/test_integration.py, README.md |

Mỗi thành viên tự kiểm tra, giải thích, commit và mở PR phần mình. Review vòng TV1 → TV4 → TV3 → TV2 → TV1. Thay TV1–TV4 bằng tên thật khi nộp.

## Kiến trúc và cây thư mục

Flask và manifest dependency tạo đầu vào. Bandit kiểm tra mã Python, pip-audit kiểm tra dependency Python, Gitleaks quét snapshot hiện tại, Trivy kiểm tra image Docker vừa build. Các parser đưa kết quả về Finding. Engine gộp theo danh tính và alias, xét waiver còn hạn rồi áp ngưỡng. Report xuất Markdown, HTML và JSON. GitHub chỉ xuất image tar.gz khi test, scanner và policy đều đạt.

- app/ chứa ứng dụng cùng requirements.txt đã khóa phiên bản.
- security_engine/ chứa models.py, parsers/, dedupe.py, policy.py, engine.py, reporting.py và CLI.
- scripts/ chứa demo_state.py, check_app.py, install_scanners.py và scan.py.
- tests/ có một file test do mỗi người phụ trách.
- .github/workflows/security.yml ghép toàn bộ công việc.
- policy.yaml dùng chung cho hai nhánh.

Finding có tool, file, line, rule_id, severity, title. Các trường bổ trợ gồm aliases, component, version, ecosystem, scope, sources và locations. Finding cấp gói có thể có line=null. Scope application biểu diễn cùng ứng dụng trong repo và image build từ chính commit đó.

## Tiến độ 4 tuần

| Tuần | Mốc cuối tuần |
| --- | --- |
| 1 | Tạo repo, chia branch, chốt model và giao diện. Mỗi người đưa code và test phần mình lên PR. |
| 2 | Ghép parser, policy, báo cáo và app; cập nhật nhánh, có đủ workflow rồi chạy full test và Actions xuyên suốt. |
| 3 | Hoàn thiện bằng chứng bốn scanner và hai nhánh demo. Đọc report, sửa dependency/image nếu phát sinh CVE. |
| 4 | Clone sạch và chạy lại, thu SHA, URL run, báo cáo và PR. Tập bảo vệ từng phần. |

## Cài đặt local

Python 3.12. Các lệnh Python, app và test dùng được trong terminal Windows với môi trường ảo. Cài scanner và workflow thực hiện trên Linux x86_64, WSL2 có Docker hoặc GitHub ubuntu-24.04.

    python -m venv .venv

Kích hoạt trên PowerShell bằng .venv/Scripts/Activate.ps1, hoặc trên Linux bằng source .venv/bin/activate. Tiếp tục từ thư mục gốc repo.

    python -m pip install -e ".[dev]"
    python -m pip install -r app/requirements.txt
    python -m pip install bandit==1.9.4 pip-audit==2.10.1
    python -m pytest -q
    python -m flask --app app:create_app run --host 127.0.0.1 --port 8080

Mở terminal đã kích hoạt môi trường ảo khác và chạy python scripts/check_app.py. App chỉ dùng lab. Flask development server phù hợp kịch bản demo này.

## Quét thật và áp chính sách trên Linux

    python scripts/install_scanners.py
    export PATH="$HOME/.local/bin:$PATH"
    docker build -t topic06-app:local .
    python scripts/scan.py --image topic06-app:local
    python -m security_engine --input reports/raw --policy policy.yaml --out reports

Installer dùng Gitleaks 8.30.1 và Trivy 0.77.0 từ GitHub Releases và đối chiếu checksum upstream. Bandit 1.9.4, pip-audit 2.10.1 được khóa trong workflow. Xem commands trong scripts/scan.py để chạy từng scanner độc lập. pip-audit phân giải manifest đã khóa, dùng dữ liệu advisory ngoài mạng.

Mã thoát CLI 0 là PASS, 1 là FAIL do chính sách, 2 là ERROR vì cấu hình, dữ liệu hay scanner. Mã 1 và 2 đều chặn artifact triển khai. Script scan vẫn thử đủ bốn nguồn nếu một công cụ lỗi. Manifest chứa trạng thái và phiên bản để engine kiểm tra. Raw report chỉ phục vụ engine và được git-ignore.

## Chính sách

policy.yaml chặn HIGH, CRITICAL và UNKNOWN. Cho phép tối đa 2 MEDIUM sau khi gộp và áp ngoại lệ hợp lệ. pip-audit có thể không cung cấp severity. Khi Trivy xác nhận cùng advisory, gói, phiên bản và scope, engine giữ severity cao nhất đã biết. Nếu UNKNOWN còn đứng riêng, cổng sẽ chặn.

Gói Python dùng tên đã chuẩn hóa, phiên bản và scope ứng dụng cùng CVE/alias. Gói hệ điều hành dùng ecosystem riêng. Các cảnh báo nguồn chỉ được gộp khi rule, file, line và scope khớp; locations giữ từng vị trí nguồn. Nguồn và alias được giữ lại để giải thích.

Mẫu ngoại lệ dùng một CVE giả cho lab. Khi áp dụng thật, thay ID và component bằng finding thực tế được chấp thuận.

    fail_on: [CRITICAL, HIGH]
    max_allowed_medium: 2
    unknown: fail
    exceptions:
      - id: "CVE-2099-0001"
        scope:
          component: "example"
        owner: "TV3"
        reason: "Temporary lab waiver"
        expires_on: "2026-12-05"

Ngày expires_on phải đặt trong dấu nháy. Ngoại lệ còn hiệu lực đến hết ngày UTC đó. Ngày hôm sau, finding được xét lại. Mỗi waiver có scope (component/file/version/ecosystem/scope), owner và reason; nên ràng buộc component + version + ecosystem cho CVE. Test policy dùng đồng hồ cố định để trình diễn trước, đúng và sau ngày hết hạn.

## Chạy trên GitHub

Tạo một repo chung, mời cả bốn tài khoản vào Collaborators và bật Actions. Dùng nhánh feature/* và PR vào main. TV1 và TV2 đưa lên trước, TV3 ghép sau khi có model, TV4 chuẩn bị workflow sớm, cập nhật nhánh từ main, có đủ workflow trước full test và chạy Actions cuối ngày 2. Repo có thể dùng README do GitHub khởi tạo làm commit đầu tiên.

Workflow chạy khi PR vào main, push vào vulnerable/secure hoặc bấm Actions → Topic 06 Security → Run workflow. Lần dispatch đầu tiên cần workflow đã ở nhánh mặc định. Chọn Settings → Branches hoặc Rulesets, yêu cầu PR, một review và status check security-gate khi tài khoản/repo hỗ trợ. Với repo riêng tư cấp quyền đọc cho giảng viên.

Run có vi phạm vẫn upload security-report gồm summary.md, security.html và decision.json. Markdown xuất vào trang Summary của job. Tải artifact, giải nén và mở security.html trong trình duyệt. Báo cáo thô được giữ ngoài artifact này. Khi tất cả đạt mới xuất deployment-image chứa topic06-image.tar.gz của chính image đã quét.

## Hai nhánh demo

Sau khi main tích hợp đủ code, TV1 thực hiện trong clone local bằng tài khoản của mình. Có thể dùng Codespaces terminal nếu đã có quyền và quota, hoặc terminal local.

    git switch main
    git pull --ff-only
    git switch -c secure
    git push -u origin secure
    git switch -c vulnerable
    python scripts/demo_state.py vulnerable
    git add app/requirements.txt app/lab_marker.py app/lab_insecure.py
    git commit -m "Add controlled secret, SAST and dependency lab flaws"
    git push -u origin vulnerable

Mở PR vulnerable → main để xem check chặn. State vulnerable tạo marker giả, module eval không được app gọi và dependency requests==2.20.0 cho scanner kiểm chứng; không thực thi eval. Có thể dùng state secret/sast/dependency để thử riêng. Dùng cùng policy và luật Gitleaks trên cả hai nhánh. Script ghép marker lúc chạy để snapshot secure không chứa nguyên chuỗi ở test/tài liệu. Với giao diện web GitHub, trong nhánh vulnerable tạo app/lab_marker.py có một phép gán LAB_MARKER. Giá trị của nó là TOPIC06_ nối DEMO_ nối KEY_ rồi 24 chữ A. Chỉ ghép chuỗi đầy đủ trong nhánh vulnerable.

Để demo sửa ngay trên PR đỏ, chạy python scripts/demo_state.py secure, git add -u app, commit rồi push vào vulnerable. Hoặc xóa app/lab_marker.py bằng giao diện GitHub trên cùng nhánh và commit. Run sau phải bỏ finding marker. Nhánh secure là bản cùng workflow/policy đã bỏ nguyên nhân.

Database CVE được cập nhật liên tục. Nếu secure còn FAIL, đọc report để sửa dependency hoặc base image thật. Nếu cần ngoại lệ tạm, ghi đúng phạm vi, lý do và hạn theo yêu cầu môn học. Nếu ERROR, kiểm tra bước download, database, báo cáo và phiên bản. Giữ kết quả thực tế trong hồ sơ.

## Bằng chứng nộp bài

Mỗi người thêm vào mô tả PR tên mình, đường dẫn code, lệnh test và kết quả thật. Ghi SHA, URL run vulnerable, URL run secure, kết luận và artifact. Lưu phiên bản scanner từ báo cáo và thời điểm run UTC. Các unit test dùng dữ liệu tổng hợp, gồm CVE-2099-0001 để minh họa. Chỉ các run scanner thật mới dùng làm bằng chứng thực nghiệm.

TV1 chạy app và giải thích diff. TV2 đọc một JSON và một SARIF. TV3 giải thích gộp alias, ngưỡng và ngoại lệ qua ngày. TV4 giải thích scanner status, job summary và thứ tự gate trước đóng gói.

## Tài liệu chính thức

- Bandit JSON — https://bandit.readthedocs.io/en/latest/formatters/json.html
- pip-audit — https://github.com/pypa/pip-audit
- Gitleaks — https://github.com/gitleaks/gitleaks
- Trivy container image — https://trivy.dev/docs/latest/target/container_image/
- OASIS SARIF 2.1.0 — https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
- GitHub Actions Job Summary — https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#adding-a-job-summary
- GitHub protected branches — https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches

## Bổ sung v2 trước khi bắt đầu

Reporting thuộc TV1; TV4 ghép vào CI. Tổng 28 file: TV1 10, TV2 3, TV3 8, TV4 7. Cập nhật nhánh riêng bằng Update branch hoặc git fetch origin / git merge origin/main / git push. ZIP nhánh cũ không tự có module mới.

Không commit file hướng dẫn có nguyên marker vào repo secure. Test app báo cáo đầy đủ bằng python -m pytest tests/test_app.py tests/test_reporting.py -q; full suite bằng python -m pytest -q. Ghi số passed/failed/skipped sau khi chạy, không lấy số liệu cũ.

Reporter hiển thị rule, severity, file/dòng, package/version, title, nguồn và metadata commit/image; locations giữ từng vị trí sau gộp. Các bước prerequisite có thể hỏng trước khi engine chạy; khi đó Summary nói rõ chưa đánh giá được, không có report giả.

Waiver demo dùng PR riêng chỉ có state secret: lấy rule/file thật, thêm hạn ngắn tương lai trong policy.yaml, chạy rồi đổi ngày quá khứ, chạy lại và lưu diff. Các finding khác cần đạt. Không merge waiver demo vào main; hai nhánh bằng chứng chính dùng cùng policy.

Tải deployment-image, giải nén topic06-image.tar.gz, docker load -i topic06-image.tar.gz; xem tag rồi docker run --rm -p 127.0.0.1:8080:8080 <tag>, kiểm tra /health. Không cần triển khai cloud. Trivy hiện quét vulnerability trong image, chưa có Dockerfile misconfiguration scan.
---

## Thông tin thành viên và Minh chứng nghiệm thu CI/CD

### 1. Danh sách thành viên

| STT | Thành viên | Mã sinh viên | Vai trò / Phụ trách chính |
| :---: | :--- | :---: | :--- |
| 1 | Hoàng Thanh Thiện | N25DCAT047 | TV1 — Quản lý dự án, Ứng dụng Flask, Báo cáo (Reporting) & Nghiệm thu |
| 2 | Phan Anh Tuấn | N25DCAT081 | TV2 — Parser chuẩn hóa dữ liệu & Mô hình đối tượng Finding |
| 3 | Trần Khánh Trân | N25DCAT080 | TV3 — Deduplication engine, Quản lý chính sách & Cơ chế Waiver |
| 4 | Đinh Phú Quốc | N25DCAT040 | TV4 — CI/CD Pipeline & Thực thi Security Gate (4 Scanners) |

### 2. Bảng bằng chứng thực nghiệm CI/CD Pipeline (TV4)

| Kịch bản kiểm thử | Branch / PR | Commit SHA | GitHub Actions Run | Trạng thái Gate | Kết quả đóng gói (`deployment-image`) |
| :--- | :---: | :---: | :--- | :---: | :---: |
| **Demo FAIL**<br>*(Chặn lỗ hổng bảo mật)* | PR #3 (`feature/tv4`) | `37930d1` | [Actions Run #47549028520](https://github.com/HoangThanhThien-N25DCAT047/devsecops-topic06-ver2/actions/runs/47549028520) | `FAIL`<br>(Phát hiện CVE-2025-47273) | **Không sinh deployment-image** (Báo cáo bảo mật vẫn được xuất) |
| **Demo ERROR**<br>*(Chặn khi thiếu report)* | PR #13 (`test/gate-missing-report`) | `9a960e7` | [Actions Run #47678359076](https://github.com/HoangThanhThien-N25DCAT047/devsecops-topic06-ver2/actions/runs/47678359076) | `ERROR`<br>(Exit code 2: thiếu bandit.json) | **Không sinh deployment-image** (Báo cáo bảo mật vẫn được xuất) |
| **Demo PASS**<br>*(Bản sạch đầy đủ 4 scanner)* | PR #3 (`feature/tv4`) | `bdc5c38` | [Actions Run #47664499306](https://github.com/HoangThanhThien-N25DCAT047/devsecops-topic06-ver2/actions/runs/47664499306) | `PASS`<br>(Exit code 0) | **Đạt** (Xuất `deployment-image` chứa file `topic06-image.tar.gz`) |
| **Demo Waiver (Còn hạn)**<br>*(TV3 & TV4 phối hợp)* | PR #14 (`feature/waiver-demo`) | `501b8b4` | [Actions Run #47753788119](https://github.com/HoangThanhThien-N25DCAT047/devsecops-topic06-ver2/actions/runs/47753788119) | `PASS`<br>(Waiver hợp lệ, active=0) | **Đạt** (Được phép đóng gói) |
| **Demo Waiver (Hết hạn)**<br>*(TV3 & TV4 phối hợp)* | PR #14 (`feature/waiver-demo`) | `bebc9a9` | [Actions Run #47754466869](https://github.com/HoangThanhThien-N25DCAT047/devsecops-topic06-ver2/actions/runs/47754466869) | `FAIL`<br>(Waiver hết hạn, active=1) | **Không sinh deployment-image** (Báo cáo bảo mật vẫn được xuất) |
| **Vulnerable FAIL**<br>*(Secret, eval và dependency cũ)* | PR #11 (`vulnerable`) | `d30f46e` | [Actions Run #47669244843](https://github.com/HoangThanhThien-N25DCAT047/devsecops-topic06-ver2/actions/runs/47669244843) | `FAIL` | **Không sinh deployment-image** (Báo cáo bảo mật vẫn được xuất) |
| **Secure PASS**<br>*(Bản sạch)* | Branch `secure` | `32a25bb` | [Actions Run #47668771797](https://github.com/HoangThanhThien-N25DCAT047/devsecops-topic06-ver2/actions/runs/47668771797) | `PASS` | **Đạt** (Artifact `deployment-image` chứa `topic06-image.tar.gz`; bằng chứng load/run và `/health` tại PR #1) |