
<div align="center">

# 🛡️ SecureGate

### Network Security Monitoring & Intrusion Prevention Tool

**A Python-based cybersecurity application for network traffic monitoring, security event management, and IP address protection.**

<br>

<img src="Topology%20final.jpg" alt="SecureGate Network Topology" width="85%">

<br>

[![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)](#supported-platforms)
[![Database](https://img.shields.io/badge/Database-MySQL-blue?logo=mysql&logoColor=white)](https://www.mysql.com/)
[![Network](https://img.shields.io/badge/Network-Scapy-green)](https://scapy.net/)
[![GUI](https://img.shields.io/badge/GUI-Tkinter-orange)](https://docs.python.org/3/library/tkinter.html)

**Developed by [Karan Mondkar](https://github.com/karan-mondkar)**

</div>

---

## 📌 About SecureGate

**SecureGate** is a Python-based network security monitoring and intrusion prevention application designed to monitor network traffic, identify suspicious activities, manage potentially malicious IP addresses, and provide security-related information through a graphical user interface.

The application combines network packet analysis, traffic monitoring, security event logging, database integration, and security management capabilities in a centralized platform.

SecureGate uses **Scapy** for packet capture and analysis, **MySQL** for database management, and **Tkinter** for its graphical interface.

### 🎯 Project Objectives

- Monitor network traffic and analyze packet information.
- Identify and record suspicious network activities.
- Manage permitted and restricted IP addresses.
- Maintain structured security event logs.
- Provide centralized security monitoring through a GUI.
- Integrate database-backed security management.
- Support additional security mechanisms such as honeypot functionality and sensitive file protection.

---

## 🚀 Key Features

<table>
<tr>
<td width="50%">

<h3>🌐 Network Monitoring</h3>

- Real-time packet capture using Scapy.
- IPv4 and IPv6 packet handling.
- TCP, UDP, ICMP, ARP and other protocol information.
- Source and destination IP analysis.
- Network interface monitoring.

</td>
<td width="50%">

<h3>🔒 IP Management</h3>

- IP blocking and unblocking.
- Whitelist management.
- Blacklist management.
- Security-related IP information management.

</td>
</tr>
<tr>
<td width="50%">

<h3>🚨 Security Monitoring</h3>

- Suspicious activity monitoring.
- Security event recording.
- Dashboard-based monitoring.
- Security alert management.

</td>
<td width="50%">

<h3>🍯 Honeypot Integration</h3>

- Honeypot-related functionality.
- Configurable honeypot destinations.
- Support for diverting selected suspicious traffic.

</td>
</tr>
<tr>
<td width="50%">

<h3>📊 Logging & Database</h3>

- JSON-based network logging.
- MySQL database integration.
- Structured security records.
- Error logging and troubleshooting.

</td>
</tr>
<tr>
<td width="50%">

<h3>📧 Email Notifications</h3>

- Email notification functionality.
- OTP-based password recovery.
- Resend API integration.

</td>
<td width="50%">

<h3>🖥️ Graphical Interface</h3>

- Tkinter-based GUI.
- Dashboard and monitoring tables.
- Search, sorting and pagination.
- Settings management.
- PDF security report export.

</td>
</tr>
</table>

---

## 🛠️ Technologies Used

| Technology | Purpose |
|:---|:---|
| Python | Core application development |
| Scapy | Network packet capture and analysis |
| Tkinter | Graphical user interface |
| MySQL | Database management |
| MySQL Connector | Database connectivity |
| JSON | Structured event logging |
| Portalocker | File locking |
| psutil | Network interface information |
| Matplotlib | Data visualization |
| bcrypt | Password hashing |
| Python-dotenv | Environment configuration |
| ReportLab | PDF report generation |
| Cryptography | Encryption and decryption |
| Resend | Email delivery |
| NSSM | Windows service management |

---

## 🏗️ System Architecture

<div align="center">

<img src="Topology%20final.jpg" alt="SecureGate System Architecture" width="90%">

<em>SecureGate network topology and architecture</em>

</div>

### Application Workflow

```text
                  SECUREGATE
                      |
          +-----------+-----------+
          |                       |
     GUI INTERFACE          NETWORK MONITOR
          |                       |
       Tkinter                   Scapy
          |                       |
          +-----------+-----------+
                      |
                DATA PROCESSING
                      |
          +-----------+-----------+
          |                       |
        MySQL                 JSON LOGS
          |                       |
          +-----------+-----------+
                      |
              SECURITY MANAGEMENT
                      |
          +-----------+-----------+
          |                       |
      IP MANAGEMENT          SECURITY ALERTS
          |                       |
    Block / Unblock          Event Management
```

---

## 📂 Project Structure

The repository contains the following important application files and supporting resources.

| File / Folder | Description |
|:---|:---|
| `gui.py` | GUI application entry script |
| `securegate_new.py` | Main GUI and application logic |
| `network_monitor.py` | Network packet monitoring component |
| `installation.py` | Installation support |
| `installation_for_windows.py` | Windows installation support |
| `mysql_start.py` | MySQL startup support |
| `windows executable/` | Windows executable resources |
| `nssm/` | Windows service management resources |
| `help.txt` | Application help information |
| `securegate_.png` | Application image |
| `securegate image.png` | Project image |
| `securegate_image.ico` | Application icon |
| `documentation.docx` | Project documentation |
| `SecureGate_DB_Config_Reference.docx` | Database configuration reference |
| `Topology.docx` | Network topology documentation |
| `Topology final.docx` | Updated topology documentation |
| `Topology final.jpg` | Network topology diagram |
| `NSSM_Useful_Commands_Guide.pdf` | NSSM reference guide |

---

## ⚙️ Installation & Setup

### Prerequisites

- Python 3
- MySQL Server
- pip
- Git
- Required Python libraries
- Appropriate network monitoring permissions

### 1. Clone the Repository

```bash
git clone https://github.com/karan-mondkar/securegate.git
```

```bash
cd securegate
```

### 2. Install System Dependencies

For Kali Linux and Debian-based distributions:

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv python3-tk
```

### 3. Create a Virtual Environment

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

### 4. Install Python Dependencies

```bash
pip install scapy mysql-connector-python python-dotenv portalocker psutil matplotlib pillow reportlab bcrypt cryptography resend ttkthemes numpy
```

Additional dependencies may be required depending on the enabled modules.

---

## ⚙️ Environment Configuration

SecureGate uses a `securegate.env` file to manage application configuration.

**Important:** Configure `SECUREGATE_BASE_DIR` to specify the application data directory. Keep database credentials, API tokens, and encryption keys private.

---

## 🗄️ Database Configuration

SecureGate uses MySQL for storing and retrieving application settings and security-related information.

Before launching the application:

1. Install and start MySQL Server.
2. Create the configured database.
3. Configure database credentials in `securegate.env`.
4. Ensure the required tables are available.
5. Verify database connectivity.

Refer to `SecureGate_DB_Config_Reference.docx` for the project's database configuration information.

---

## ▶️ Running SecureGate

### Start MySQL

On Kali Linux:

```bash
sudo systemctl start mariadb
```

### Launch the Application

```bash
python3 gui.py
```

Network packet capture may require elevated privileges or appropriate Linux capabilities.

For Windows, refer to the provided installation scripts:

- `installation.py`
- `installation_for_windows.py`

---

## 📁 Logging & Monitoring

SecureGate maintains structured JSON logs for network monitoring and security event information.

| Log File | Description |
|:---|:---|
| `securegate_detailed_log1.json` | Stage 1 monitoring records |
| `securegate_detailed_log2.json` | Stage 2 monitoring records |
| `imp_detailed_log.json` | Important monitoring records |
| `securegate_error.log` | Application error information |

The network monitoring component uses a queue to process records and periodically transfers data between logging stages.

---

## 💻 Supported Platforms

| Operating System | Support |
|:---|:---|
| Kali Linux | Linux deployment and testing |
| Debian-based Linux | Supported with dependencies |
| Windows | Installation and service management support |

Platform-specific configuration, permissions, and dependencies may be required.

---

## 🔐 Security Considerations

- Use SecureGate only on networks you own or are authorized to monitor.
- Protect database credentials and API tokens.
- Never expose encryption keys.
- Restrict access to network logs.
- Configure IP blocking and honeypot destinations carefully.
- Use appropriate permissions for packet capture.
- Back up important application data.

---

## 🔧 Troubleshooting

<details>
<summary><strong>Database connection errors</strong></summary>

Verify that MySQL is running and that the database credentials, port, and database name are correct.

</details>

<details>
<summary><strong>Network packet capture errors</strong></summary>

Verify the network interface, Scapy installation, and packet capture permissions.

</details>

<details>
<summary><strong>Missing environment file</strong></summary>

Ensure that `securegate.env` exists in the expected application directory and contains the required settings.

</details>

<details>
<summary><strong>Python import errors</strong></summary>

Check project file availability, installed dependencies, and circular imports between Python modules.

</details>

<details>
<summary><strong>GUI display errors</strong></summary>

On Linux, verify that Tkinter is installed and a graphical display session is available.

</details>

---

## 🚀 Future Improvements

- Enhanced suspicious traffic detection.
- Improved real-time network visualization.
- Advanced security event correlation.
- Improved cross-platform deployment.
- Centralized configuration and file management.
- Enhanced security reporting and analytics.
- Improved automated testing and error handling.

---

## ⚠️ Disclaimer

SecureGate is developed for educational purposes, authorized cybersecurity assessments, and network security monitoring.

Users are responsible for ensuring they have appropriate authorization before monitoring networks, capturing traffic, blocking IP addresses, or performing security-related activities.

The developer is not responsible for unauthorized use or misuse of this software.

---

<div align="center">

## 👨‍💻 Developer

### Karan Mondkar

**Cybersecurity Enthusiast | Ethical Hacking | Python Development**

[![GitHub](https://img.shields.io/badge/GitHub-karan--mondkar-181717?logo=github)](https://github.com/karan-mondkar)

**SecureGate – Network Security Monitoring & Intrusion Prevention Tool**

⭐ If you find this project interesting, consider exploring the repository!

</div>
