🔐 Secure Real-Time Medical Telemetry System

STM32F411RE • FreeRTOS • AES-128-GCM • UART DMA • Python Visualization

A secure real-time medical telemetry framework built on the STM32F411RE ARM Cortex-M4 microcontroller using FreeRTOS, mbedTLS, and UART DMA.

This project uses software-generated (simulated) physiological telemetry data, including ECG waveforms, heart rate, SpO₂, and body temperature, to demonstrate secure acquisition, processing, encryption, transmission, and visualization of medical data in a real-time embedded environment.

The primary objective of this project is to demonstrate concepts in:

• Real-Time Operating Systems (RTOS)
• Embedded System Design
• Secure Communication
• AES-128-GCM Authenticated Encryption
• UART DMA Communication
• Inter-Task Synchronization
• Host-Device Integration

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🚀 Key Features

✓ Software-generated physiological telemetry simulation
✓ Real-time multitasking using FreeRTOS
✓ AES-128-GCM authenticated encryption
✓ Non-blocking communication using UART DMA
✓ Inter-task communication using Queues and Semaphores
✓ Independent Watchdog (IWDG) supervision
✓ Runtime diagnostics and fault monitoring
✓ Packet authentication and integrity verification
✓ Python-based telemetry visualization
✓ Multi-threaded embedded software architecture

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🏗️ System Architecture

                  +-----------------------------------+
                  |        STM32F411RE Core           |
                  +-----------------------------------+
                                    |
                         FreeRTOS Scheduler
                                    |
         +-----------------+--------+--------+------------------+
         |                 |                 |                  |
         ▼                 ▼                 ▼                  ▼
   [ VitalTask ]    [ CryptoTask ]    [ UartDmaTask ]    [ MonitorTask ]
         |                 |                 |                  |
         ▼                 ▼                 ▼                  ▼
     Raw Vitals      AES-GCM Data      UART DMA TX       System Monitor
         |                 |                 |
         +-----------------+-----------------+
                                    |
                                    ▼
                            USB Virtual COM
                                    |
                                    ▼
                           Python Receiver
                                    |
                                    ▼
                       AES-GCM Authentication
                                    |
                                    ▼
                      Real-Time Visualization

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
⚙️ FreeRTOS Task Architecture

VitalTask
Priority: Normal

Function:
Generates simulated ECG waveforms, heart rate, SpO₂, and temperature telemetry packets and forwards them to the encryption task.

CryptoTask
Priority: High

Function:
Encrypts telemetry packets using AES-128-GCM, generates authentication tags, and forwards encrypted packets for transmission.

UartDmaTask
Priority: High

Function:
Transmits encrypted telemetry packets using non-blocking UART DMA communication and synchronizes completion using semaphores.

MonitorTask
Priority: Low

Function:
Monitors system health, stack usage, runtime statistics, and refreshes the Independent Watchdog.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🔐 Security Architecture

To ensure confidentiality, authenticity, and integrity of telemetry data, the system implements Authenticated Encryption with Associated Data (AEAD) using AES-128-GCM.

Security Features

• Encryption Standard: AES-128-GCM
• Authentication Tag: 128-bit verification tag
• Initialization Vector: Unique 96-bit IV per packet
• Integrity Verification: Detection of packet tampering
• Replay Protection: Non-repeating IV generation
• Authenticated Decryption: Invalid packets are discarded

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🛠️ Technology Stack

Embedded Hardware

• STM32 Nucleo-F411RE
• ARM Cortex-M4 @ 100 MHz
• 512 KB Flash
• 128 KB SRAM

Firmware

• STM32CubeIDE
• STM32 HAL
• CMSIS-RTOS v1
• FreeRTOS Kernel
• mbedTLS

Host Application

• Python 3
• PySerial
• Cryptography
• Matplotlib

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📂 Project Structure

secure-rtos-telemetry-stm32/

├── Core/                 Application code and FreeRTOS tasks
├── Drivers/              STM32 HAL and CMSIS drivers
├── Middlewares/          FreeRTOS kernel
├── MBEDTLS/              AES-GCM cryptographic library
├── python_receiver/      Python receiver and visualization
├── docs/                 Screenshots and diagrams

├── secure-rtos-telemetry-stm32.ioc
├── README.md
└── .gitignore

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📸 Demonstration

https://drive.google.com/drive/folders/1hic1t2e3JTPBbUTOt2A08kYRcPS9kM-X?usp=drive_link
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🚀 Getting Started

1. Clone the Repository

git clone https://github.com/Rashmi442/secure-rtos-telemetry-stm32.git

2. Firmware Setup

• Open the project using STM32CubeIDE
• Connect the STM32 Nucleo-F411RE board
• Build the project
• Flash and debug the firmware

3. Python Receiver Setup

cd python_receiver

pip install -r requirements.txt

python receiver.py --port COM3 --baud 115200

Replace COM3 with your target serial port.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📊 Project Highlights

• Real-time embedded software design
• RTOS task scheduling and synchronization
• UART DMA asynchronous communication
• AES-GCM authenticated encryption
• Embedded watchdog implementation
• Host-side packet authentication and visualization
• STM32 and Python integration
• Multi-threaded secure telemetry framework

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🗺️ Future Improvements

□ ESP8266/ESP32 wireless telemetry
□ MQTT over TLS communication
□ Cloud dashboard integration
□ AD8232 ECG sensor integration
□ MAX30102 pulse oximeter integration
□ AI-based anomaly detection
□ OTA firmware updates

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📌 Note

This project currently utilizes software-generated physiological telemetry data to validate the real-time scheduling, secure communication, encryption, and telemetry pipeline architecture.
The framework is designed to support integration with physical biomedical sensors such as the AD8232 ECG module and MAX30102 pulse oximeter in future versions.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
👩‍💻 Author

Rashmi R
B.E. Electronics and Communication Engineering
GitHub: https://github.com/Rashmi442
Email: rashmiramasamy07@gmail.com

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📄 License

This project is licensed under the MIT License.
