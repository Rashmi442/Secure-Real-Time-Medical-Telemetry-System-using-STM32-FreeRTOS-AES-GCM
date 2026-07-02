# =============================================================================
# PROJECT:
#     Secure Real-Time Medical Telemetry Receiver
#
# PLATFORM:
#     Python 3.x
#
# HARDWARE INTERFACE:
#     STM32F411RE + FreeRTOS + UART DMA + AES-128-GCM
#
# DESCRIPTION:
#
#     This application receives encrypted medical telemetry
#     packets from an STM32-based medical monitoring node.
#
#     The receiver performs:
#
#         • UART frame synchronization
#         • AES-128-GCM authenticated decryption
#         • Device authentication
#         • Replay attack detection
#         • Packet loss detection
#         • Real-time ECG visualization
#         • Heart Rate monitoring
#         • SpO2 monitoring
#         • Body Temperature monitoring
#
# SECURITY FEATURES:
#
#         • AES-128-GCM authenticated encryption
#         • Device-specific session key derivation
#         • Additional Authenticated Data (AAD)
#         • Replay attack prevention
#         • Packet integrity verification
#
# FRAME FORMAT:
#
#     Byte Position
#
#     0-1     : Start Marker (0xAA55)
#     2-5     : Sequence Number
#     6-17    : Initialization Vector
#     18-33   : Ciphertext
#     34-49   : Authentication Tag
#     50-51   : End Marker (0x55AA)
#
#     Total Frame Size = 52 Bytes
#
# AUTHOR:
#     Rashmi R
#
# =============================================================================

import sys
import serial
import struct
import threading
import collections

from Crypto.Cipher import AES

import tkinter as tk
from tkinter import ttk

import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg


# =============================================================================
# USER CONFIGURATION
#
# Modify only these values when changing boards.
# =============================================================================

SERIAL_PORT = 'COM3'

TARGET_DEVICE_UID0 = 0x00500061
TARGET_DEVICE_UID1 = 0x4247500C


# =============================================================================
# COMMUNICATION PARAMETERS
# =============================================================================

BAUD_RATE = 115200

# Must exactly match the STM32 master_secret[]
MASTER_SECRET = b"MED_SECURE_KEY12"


# =============================================================================
# FRAME PARAMETERS
#
# Frame Layout:
#
#   Start Marker      : 2 bytes
#   Sequence Number   : 4 bytes
#   IV                : 12 bytes
#   Ciphertext        : 16 bytes
#   AuthenticationTag : 16 bytes
#   End Marker        : 2 bytes
#
# Total = 52 bytes
# =============================================================================

FRAME_SIZE = 52

FRAME_START = 0xAA55

FRAME_END = 0x55AA


# =============================================================================
# SESSION KEY DERIVATION
#
# The STM32 transmitter and Python receiver derive identical
# AES session keys using:
#
#       SessionKey =
#           MasterSecret XOR DeviceUID
#
# This binds the communication channel to a specific STM32
# microcontroller and prevents unauthorized devices from
# generating valid encrypted telemetry packets.
#
# This function mirrors the STM32 DeriveSessionKey()
# implementation exactly.
# =============================================================================

def generate_session_key() -> bytes:

    uid_bytes = struct.pack(
        "<II",
        TARGET_DEVICE_UID0,
        TARGET_DEVICE_UID1
    )

    derived = bytearray(16)

    for i in range(16):

        derived[i] = (
            MASTER_SECRET[i]
            ^
            uid_bytes[i % 8]
        )

    return bytes(derived)


# Shared AES session key
SESSION_KEY = generate_session_key()


# =============================================================================
# MAIN APPLICATION CLASS
# =============================================================================

class TelemetryReceiverApp:

    # =========================================================================
    # APPLICATION INITIALIZATION
    #
    # Initializes:
    #
    #     • Window
    #     • ECG buffers
    #     • Security counters
    #     • User interface
    #     • ECG plotting engine
    #     • Serial receiver thread
    #     • 30 ms GUI refresh engine
    # =========================================================================

    def __init__(self, root):

        self.root = root

        self.root.title(
            "High-Assurance Medical Telemetry Node (AES-GCM-128)"
        )

        self.root.geometry("960x700")

        self.root.configure(
            bg="#F4F6F9"
        )


        # =============================================================
        # ECG visualization buffer
        #
        # Maintains the latest 150 ECG samples.
        # =============================================================

        self.ecg_data = collections.deque(
            [0.0] * 150,
            maxlen=150
        )


        # =============================================================
        # Latest telemetry values received from STM32.
        #
        # Serial thread updates these values.
        # GUI thread displays them every 30 ms.
        # =============================================================

        self.latest_ecg = 0.0

        self.latest_hr = 0

        self.latest_spo2 = 0

        self.latest_temp = 0.0


        # =============================================================
        # Security and diagnostic counters
        # =============================================================

        self.last_sequence = None

        self.total_received_packets = 0

        self.packet_loss_count = 0

        self.gcm_auth_failures = 0

        self.replay_rejected_count = 0


        # =============================================================
        # Build graphical user interface
        # =============================================================

        self._build_ui()

        self._build_plot()


        # =============================================================
        # Start serial receiver
        # =============================================================

        self.running = True

        threading.Thread(
            target=self._serial_loop,
            daemon=True
        ).start()


        # =============================================================
        # Start GUI refresh timer
        #
        # GUI updates every 30 milliseconds.
        # =============================================================

        self.root.after(
            30,
            self._periodic_update
        )
    # =========================================================================
    # USER INTERFACE CONSTRUCTION
    #
    # Builds:
    #
    #     • Heart Rate display
    #     • SpO2 display
    #     • Temperature display
    #     • Security diagnostics
    #     • Communication statistics
    #     • System status bar
    #
    # =========================================================================
    def _build_ui(self):

        bold12 = {
            "bg": "#F4F6F9",
            "font": ("Arial", 12, "bold")
        }

        bold10 = {
            "bg": "#EAECEE",
            "font": ("Arial", 10, "bold")
        }

        # =============================================================
        # Vital signs panel
        # =============================================================
        top = tk.Frame(
            self.root,
            bg="#F4F6F9",
            pady=15
        )

        top.pack(fill=tk.X)

        self.lbl_hr = tk.Label(
            top,
            text="Heart Rate: -- BPM",
            fg="#D32F2F",
            **bold12
        )

        self.lbl_spo2 = tk.Label(
            top,
            text="Oxygen Saturation: -- % SpO2",
            fg="#1976D2",
            **bold12
        )

        self.lbl_temp = tk.Label(
            top,
            text="Core Temp: --.-- °C",
            fg="#388E3C",
            **bold12
        )

        self.lbl_hr.pack(
            side=tk.LEFT,
            expand=True
        )

        self.lbl_spo2.pack(
            side=tk.LEFT,
            expand=True
        )

        self.lbl_temp.pack(
            side=tk.LEFT,
            expand=True
        )


        # =============================================================
        # Diagnostics panel
        # =============================================================
        mid = tk.Frame(
            self.root,
            bg="#EAECEE",
            pady=8
        )

        mid.pack(
            fill=tk.X,
            padx=10,
            pady=5
        )

        self.lbl_pkts = tk.Label(
            mid,
            text="Packets Received: 0",
            fg="#2C3E50",
            **bold10
        )

        self.lbl_lost = tk.Label(
            mid,
            text="Packets Lost: 0",
            fg="#A04000",
            **bold10
        )

        self.lbl_gcm = tk.Label(
            mid,
            text="GCM Failures: 0",
            fg="#78281F",
            **bold10
        )

        self.lbl_replay = tk.Label(
            mid,
            text="Replay Packets Blocked: 0",
            fg="#6C3483",
            **bold10
        )

        self.lbl_pkts.pack(
            side=tk.LEFT,
            expand=True
        )

        self.lbl_lost.pack(
            side=tk.LEFT,
            expand=True
        )

        self.lbl_gcm.pack(
            side=tk.LEFT,
            expand=True
        )

        self.lbl_replay.pack(
            side=tk.LEFT,
            expand=True
        )


        # =============================================================
        # Status bar
        # =============================================================
        self.lbl_status = tk.Label(
            self.root,
            text="Waiting for STM32 telemetry node...",
            bd=1,
            relief=tk.SUNKEN,
            anchor=tk.W,
            font=("Arial", 10),
            bg="#EEEEEE"
        )

        self.lbl_status.pack(
            side=tk.BOTTOM,
            fill=tk.X
        )


    # =========================================================================
    # ECG VISUALIZATION ENGINE
    #
    # Displays the latest 150 ECG samples.
    #
    # The graph is refreshed every 30 ms to provide
    # deterministic real-time visualization.
    #
    # =========================================================================
    def _build_plot(self):

        self.fig, self.ax = plt.subplots(
            figsize=(6, 3.5)
        )

        self.fig.patch.set_facecolor(
            '#F4F6F9'
        )

        self.ax.set_facecolor(
            '#FFFFFF'
        )

        # =============================================================
        # ECG waveform object
        # =============================================================
        self.line, = self.ax.plot(
            range(150),
            self.ecg_data,
            color='#E60000',
            lw=1.5
        )

        self.ax.set_xlim(
            0,
            149
        )

        self.ax.set_ylim(
            -1.5,
            1.5
        )

        self.ax.set_title(
            "Decrypted Secure ECG Waveform Monitoring Vector",
            fontdict={
                'fontsize': 11,
                'fontweight': 'bold'
            }
        )

        self.ax.grid(
            True,
            linestyle=':',
            color='#CCCCCC'
        )

        self.canvas = FigureCanvasTkAgg(
            self.fig,
            master=self.root
        )

        self.canvas.get_tk_widget().pack(
            fill=tk.BOTH,
            expand=True,
            padx=10,
            pady=5
        )


    # =========================================================================
    # PERIODIC GUI REFRESH ENGINE
    #
    # Executes every 30 ms.
    #
    # Responsibilities:
    #
    #     • Update Heart Rate
    #     • Update SpO2
    #     • Update Temperature
    #     • Update ECG waveform
    #     • Update diagnostics
    #     • Update communication statistics
    #
    # Using a deterministic timer instead of updating the
    # GUI directly from the serial thread produces smoother
    # ECG animation and more predictable system behavior.
    #
    # =========================================================================
    def _periodic_update(self):

        # =============================================================
        # Update vital signs
        # =============================================================
        self.lbl_hr.config(
            text=f"Heart Rate: {self.latest_hr} BPM"
        )

        self.lbl_spo2.config(
            text=
            f"Oxygen Saturation: "
            f"{self.latest_spo2} % SpO2"
        )

        self.lbl_temp.config(
            text=
            f"Core Temp: "
            f"{self.latest_temp:.2f} °C"
        )


        # =============================================================
        # Update ECG waveform
        # =============================================================
        self.ecg_data.append(
            self.latest_ecg
        )

        self.line.set_xdata(
            range(len(self.ecg_data))
        )

        self.line.set_ydata(
            self.ecg_data
        )

        # Force immediate redraw
        self.canvas.draw()


        # =============================================================
        # Update statistics
        # =============================================================
        self._refresh_counters()


        # =============================================================
        # Update status
        # =============================================================
        if self.gcm_auth_failures == 0 and \
           self.replay_rejected_count == 0:

            self.lbl_status.config(
                text=
                "System OK — "
                "AES-GCM Link Healthy | "
                f"Received: "
                f"{self.total_received_packets} packets",
                fg="black"
            )


        # =============================================================
        # Schedule next refresh
        # =============================================================
        if self.running:

            self.root.after(
                30,
                self._periodic_update
            )
    # =========================================================================
    # SERIAL COMMUNICATION ENGINE
    #
    # Runs in a dedicated background thread.
    #
    # Responsibilities:
    #
    #     • Receive UART bytes from STM32
    #     • Synchronize to packet boundaries
    #     • Detect replay attacks
    #     • Detect packet loss
    #     • Perform AES-GCM authentication
    #     • Decrypt telemetry payload
    #     • Extract medical parameters
    #
    # The GUI is never updated directly from this thread.
    # Instead, the newest values are stored and the GUI
    # refresh thread updates the display every 30 ms.
    #
    # =========================================================================
    def _serial_loop(self):

        # =============================================================
        # Open serial port
        # =============================================================
        try:

            ser = serial.Serial(
                SERIAL_PORT,
                BAUD_RATE,
                timeout=0.5
            )

        except Exception as e:

            self._set_status(
                f"ERROR: Cannot open {SERIAL_PORT} — {e}",
                "red"
            )

            return


        self._set_status(
            "Serial port open. Waiting for secure frames...",
            "green"
        )


        # =============================================================
        # Main receiver loop
        # =============================================================
        while self.running:

            # ---------------------------------------------------------
            # FRAME SYNCHRONIZATION
            #
            # UART is a continuous byte stream.
            #
            # We must search for the unique start
            # marker (0xAA55) before attempting to
            # decode a packet.
            # ---------------------------------------------------------
            b = ser.read(1)

            if not b:
                continue

            if b[0] != 0x55:
                continue

            b2 = ser.read(1)

            if not b2:
                continue

            if b2[0] != 0xAA:
                continue


            # ---------------------------------------------------------
            # Read remaining frame bytes
            # ---------------------------------------------------------
            rest = ser.read(
                FRAME_SIZE - 2
            )

            if len(rest) < FRAME_SIZE - 2:
                continue


            # ---------------------------------------------------------
            # Frame structure:
            #
            # seq        : 4 bytes
            # iv         : 12 bytes
            # ciphertext : 16 bytes
            # tag        : 16 bytes
            # end marker : 2 bytes
            # ---------------------------------------------------------
            seq, = struct.unpack_from(
                "<I",
                rest,
                0
            )

            iv = rest[4:16]

            ciphertext = rest[16:32]

            tag = rest[32:48]

            end, = struct.unpack_from(
                "<H",
                rest,
                48
            )


            # ---------------------------------------------------------
            # Verify end marker
            # ---------------------------------------------------------
            if end != FRAME_END:
                continue


            # =========================================================
            # REPLAY ATTACK DETECTION
            #
            # Sequence numbers must always increase.
            #
            # Duplicate packets:
            #
            #     seq == previous_seq
            #
            # Old packets:
            #
            #     seq < previous_seq
            #
            # are treated as replay attacks.
            # =========================================================
            if seq == 0 and \
               self.last_sequence is not None and \
               self.last_sequence > 0:

                self._set_status(
                    "[INFO] STM32 restarted. "
                    "Resetting replay counter.",
                    "blue"
                )

                self.last_sequence = None


            if self.last_sequence is not None:

                delta = (
                    seq -
                    self.last_sequence
                ) & 0xFFFFFFFF


                # -----------------------------------------------------
                # Exact duplicate packet
                # -----------------------------------------------------
                if delta == 0:

                    self.replay_rejected_count += 1

                    self._set_status(
                        f"REPLAY DETECTED "
                        f"(duplicate seq={seq})",
                        "red"
                    )

                    continue


                # -----------------------------------------------------
                # Sequence moved backwards
                # -----------------------------------------------------
                if delta > 0x80000000:

                    self.replay_rejected_count += 1

                    self._set_status(
                        f"REPLAY DETECTED "
                        f"(old seq={seq})",
                        "red"
                    )

                    continue


                # -----------------------------------------------------
                # Packet loss detection
                #
                # Example:
                #
                # Previous = 100
                # Current  = 104
                #
                # Missing:
                #
                #     101
                #     102
                #     103
                # -----------------------------------------------------
                if delta > 1:

                    self.packet_loss_count += (
                        delta - 1
                    )


            # =========================================================
            # AES-128-GCM AUTHENTICATED DECRYPTION
            #
            # AES-GCM performs:
            #
            #     1. Decryption
            #     2. Authentication
            #     3. Integrity verification
            #
            # Any modification to the packet causes
            # authentication failure.
            # =========================================================
            aad = rest[0:4]

            try:

                cipher = AES.new(
                    SESSION_KEY,
                    AES.MODE_GCM,
                    nonce=iv
                )

                # -----------------------------------------------------
                # Additional Authenticated Data
                #
                # Sequence number is authenticated
                # but not encrypted.
                # -----------------------------------------------------
                cipher.update(aad)

                decrypted = \
                    cipher.decrypt_and_verify(
                        ciphertext,
                        tag
                    )

            except ValueError:

                self.gcm_auth_failures += 1

                self._set_status(
                    "SECURITY ALERT: "
                    "GCM authentication failed",
                    "red"
                )

                continue

            except Exception as e:

                self._set_status(
                    f"Decrypt error: {e}",
                    "red"
                )

                continue


            # =========================================================
            # TELEMETRY DATA EXTRACTION
            #
            # TelemetryData_t:
            #
            #     int16_t ecgWave
            #     uint8_t heartRate
            #     uint8_t spo2
            #     uint16_t temperature
            # =========================================================
            try:

                raw_ecg, hr, spo2, raw_temp = \
                    struct.unpack_from(
                        "<hBBH",
                        decrypted,
                        0
                    )

            except struct.error as e:

                self._set_status(
                    f"Struct parse error: {e}",
                    "red"
                )

                continue


            # ---------------------------------------------------------
            # Convert engineering units
            # ---------------------------------------------------------
            ecg = raw_ecg / 1000.0

            temp = raw_temp / 100.0


            # ---------------------------------------------------------
            # Store latest telemetry values
            #
            # The GUI thread will display these
            # during the next 30 ms refresh cycle.
            # ---------------------------------------------------------
            self.latest_ecg = ecg

            self.latest_hr = hr

            self.latest_spo2 = spo2

            self.latest_temp = temp


            # ---------------------------------------------------------
            # Update statistics
            # ---------------------------------------------------------
            self.last_sequence = seq

            self.total_received_packets += 1


            # ---------------------------------------------------------
            # Debug console output
            #
            # Useful during development and testing.
            # ---------------------------------------------------------
            print(
                f"SEQ={seq:6d}  "
                f"HR={hr:3d}  "
                f"SpO2={spo2:3d}  "
                f"TEMP={temp:.2f}  "
                f"ECG={ecg:.3f}"
            )
    # =========================================================================
    # DIAGNOSTIC COUNTER UPDATE
    #
    # Updates all communication and security statistics
    # displayed on the graphical interface.
    #
    # Counters include:
    #
    #     • Total packets received
    #     • Lost packets
    #     • AES-GCM authentication failures
    #     • Replay attacks blocked
    #
    # =========================================================================
    def _refresh_counters(self):

        self.lbl_pkts.config(
            text=
            f"Packets Received: "
            f"{self.total_received_packets}"
        )

        self.lbl_lost.config(
            text=
            f"Packets Lost: "
            f"{self.packet_loss_count}"
        )

        self.lbl_gcm.config(
            text=
            f"GCM Failures: "
            f"{self.gcm_auth_failures}"
        )

        self.lbl_replay.config(
            text=
            f"Replay Packets Blocked: "
            f"{self.replay_rejected_count}"
        )


    # =========================================================================
    # STATUS BAR UPDATE
    #
    # Updates the status bar at the bottom of the GUI.
    #
    # Colors:
    #
    #     Black  : Normal operation
    #     Green  : Connection established
    #     Blue   : Informational event
    #     Red    : Error or security violation
    #
    # =========================================================================
    def _set_status(self, message, color):

        self.root.after(
            0,
            lambda:
            self.lbl_status.config(
                text=message,
                fg=color
            )
        )


    # =========================================================================
    # APPLICATION SHUTDOWN
    #
    # Gracefully terminates:
    #
    #     • Serial receiver thread
    #     • GUI update timer
    #     • Tkinter application
    #
    # =========================================================================
    def close(self):

        self.running = False

        self.root.destroy()



# =============================================================================
# APPLICATION ENTRY POINT
#
# Creates:
#
#     • Main Tkinter window
#     • Telemetry receiver object
#     • Window close handler
#
# =============================================================================
if __name__ == "__main__":

    root = tk.Tk()

    app = TelemetryReceiverApp(root)

    # =============================================================
    # Register graceful shutdown callback
    # =============================================================
    root.protocol(
        "WM_DELETE_WINDOW",
        app.close
    )

    # =============================================================
    # Start graphical event loop
    # =============================================================
    root.mainloop()
