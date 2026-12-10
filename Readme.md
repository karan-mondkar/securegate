
<div align="center">

# 🛡️ SecureGate

### Network Security Monitoring & Intrusion Prevention Tool

**A Python-based cybersecurity application for network traffic monitoring, security event management, and IP address protection.**

<br>

<img src="SecureGate Cybersecurity profile pic.jpeg" alt="SecureGate Network Topology" width="85%">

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

## SecureGate – System Workflow

<div align="center">

  <h3>SECUREGATE – GATEWAY FIREWALL</h3>
  <p><b>Real-Time Network Monitoring &amp; Security Management</b></p>

  <table>
    <tr>
      <td align="center">
        <b>Incoming / Outgoing Network Traffic</b><br>
        <sub>Network packets passing through the SecureGate gateway</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>SCAPY – REAL-TIME PACKET CAPTURE</b><br>
        <sub>Captures packets and extracts network information</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>PACKET ANALYSIS &amp; INFORMATION EXTRACTION</b><br>
        <sub>IP addresses, ports, protocols, timestamps and packet details</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>LOCAL JSON LOGGING</b><br>
        <sub>Stores captured packet information locally on the PC</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>JSON FILES – LOCAL STORAGE</b><br>
        <sub>Intermediate storage layer to avoid per-packet database writes</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>DATABASE PROCESSING</b><br>
        <sub>Processes locally stored JSON data for database insertion</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>MYSQL DATABASE</b><br>
        <sub>Stores processed network and security records</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>TKINTER GUI – DASHBOARD</b><br>
        <sub>Retrieves and displays stored network information</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>MONITORING &amp; SECURITY ANALYSIS</b><br>
        <sub>Analyses network activity and identifies suspicious behaviour</sub>
      </td>
    </tr>
    <tr><td align="center">↓</td></tr>
    <tr>
      <td align="center">
        <b>SECURITY DECISION &amp; MANAGEMENT</b><br>
        <sub>Configured security controls and management actions</sub>
      </td>
    </tr>
    <tr>
      <td align="center">
        <table>
          <tr>
            <td align="center"><b>IP Block / Unblock</b></td>
            <td align="center"><b>Whitelist / Blacklist</b></td>
          </tr>
          <tr>
            <td align="center"><b>Security Alerts</b></td>
            <td align="center"><b>Other Security Controls</b></td>
          </tr>
        </table>
      </td>
    </tr>
  </table>

  <h4>ADDITIONAL APPLICATION FEATURES</h4>
  <table>
    <tr>
      <td align="center"><b>Dashboard Charts</b></td>
      <td align="center"><b>PDF Security Reports</b></td>
      <td align="center"><b>GeoIP Lookup</b></td>
    </tr>
    <tr>
      <td align="center"><b>Email Notifications</b></td>
      <td align="center"><b>Honeypot Settings</b></td>
      <td align="center"><b>Sensitive File Protection</b></td>
    </tr>
  </table>

</div>

### Why Local JSON Storage?

SecureGate uses local JSON logging as an intermediate storage layer instead of writing every captured packet directly to MySQL. This reduces frequent database operations during real-time packet monitoring and allows the collected data to be processed and stored in MySQL later.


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
