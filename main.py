import tkinter as tk
from tkinter import ttk
import pandas as pd
import requests
import warnings
warnings.filterwarnings("ignore", message="X does not have valid feature names")
import joblib
import threading
import collections
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from scapy.all import sniff, IP
from fpdf import FPDF
import winsound
import csv
import ctypes
from datetime import datetime
import os
import geocoder

# --- 1. DATA STORAGE & SETTINGS ---
# Deque stores the last 50 packet counts for the live graph
packet_history = collections.deque([0]*50, maxlen=50)
total_packets = 0
threats_detected = 0
is_monitoring = False

# Load the pre-trained AI Model (The Brain)
model = joblib.load('ids_brain.pkl')

# Create a dictionary to store locations we already found
location_cache = {}

def get_location(ip):
    
   if ip == "127.0.0.1" or ip.startswith("192.168."):
    return "Local Network"

    
    if ip in location_cache:
        return location_cache[ip]

    
    try:
        g = geocoder.ip(ip)
        if g.ok:
            loc = f"{g.city}, {g.country}"
            location_cache[ip] = loc
            return loc
        else:
            return "Unknown (Rate Limited)" 
    except:
        return "Tracking Error"

def log_threat(ip, location, size):
    filename = 'security_logs.csv'
    file_exists = os.path.isfile(filename)
    
    if location == "Unknown Location" or location == "Error Tracking IP":
        try:
            import geocoder
            g = geocoder.ip(ip)
            if g.city:
                location = f"{g.city}, {g.country}"
            
        except:
            pass

    with open(filename, 'a', newline='') as f:
        writer = csv.writer(f)

        if not file_exists:
            writer.writerow(['Timestamp', 'Source_IP', 'Location', 'Packet_Size', 'Status'])
            
        timestamp = datetime.now().strftime("%d-%m-%y %H:%M:%S")
        writer.writerow([timestamp, ip, location, size, "THREAT"])
        
        
        f.flush() 
        os.fsync(f.fileno())
    print(f"[+] Logged to CSV: {ip}")

def predict_threat(ip, loc, size):
    """
    Predict threats using exact feature names and order required by the model.
    """
    # Create the dictionary with correct names
    # Note: We use 'size' for 'Length' and a dummy '6' (TCP) for 'Protocol'
    data = {'Protocol': [6], 'Length': [size]}
    
    # Create DataFrame - This ensures names and order are perfect
    input_data = pd.DataFrame(data)
    
    # Make prediction
    prediction = model.predict(input_data)
    return prediction[0]

# List of trusted IP addresses that should NEVER be blocked
# 127.0.0.1 is your local machine
# You can add your phone or router's IP here as well
WHITE_LIST = ["127.0.0.1", "192.168.1.1"]

def export_to_excel():
    import os
    if not os.path.exists('security_logs.csv'):
        print("[!] Error: No data found to export. Please start the scan first.")
        return
    
    try:
        df = pd.read_csv('security_logs.csv')
        df.to_excel('IDS_Security_Report.xlsx', index=False)
        print("[+] Report exported to Excel successfully!")
    except Exception as e:
        print(f"[X] Excel Export Error: {e}")

    with pd.ExcelWriter('IDS_Security_Report.xlsx', engine='openpyxl') as writer:
        df.to_excel(writer, index=False, sheet_name='Sheet1')
        worksheet = writer.sheets['Sheet1']
        
        # This code loops through columns and sets width automatically
        for col in worksheet.columns:
            max_length = 0
            column = col[0].column_letter # Get column name
            for cell in col:
                try:
                    if len(str(cell.value)) > max_length:
                        max_length = len(cell.value)
                except: pass
            adjusted_width = (max_length + 2)
            worksheet.column_dimensions[column].width = adjusted_width



def is_whitelisted(ip):
    """
    Checks if an IP address is in the safe list to prevent 
    blocking important local connections.
    """
    if ip in WHITE_LIST:
        return True
    return False

def block_ip(ip_address):
    """To block IP in Windows Firewall"""
    try:
        rule_name = f"IDS_Block_{ip_address}"
        command = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip_address}'

        os.system(command)
        print(f"[!] Successfully blocked: {ip_address}")
    except Exception as e:
        print(f"Error blocking IP: {e}")

 

# --- 2. PACKET PROCESSING & LOGGING ---
def process_packet(packet_data):
    """
    Process raw packet data into the format the AI model expects.
    """
    try:
        # packet_data usually comes as [length, protocol] from the sniffer
        # We must use the exact names 'Length' and 'Protocol' in this order
        data = {'Protocol': [packet_data[1]], 'Length': [packet_data[0]]}
        
        input_df = pd.DataFrame(data)
        
        # Predict using the trained model
        result = model.predict(input_df)
        return result[0]
    except Exception as e:
        # This will help us see if there is any other data error
        print(f"Error in process_packet: {e}")
        return "SAFE"

def update_gui(total, threats, status):
    """
    Updates the labels and status indicator in the Tkinter window.
    """
    lbl_packets.config(text=f"Total Packets: {total}")
    lbl_threats.config(text=f"Threats Detected: {threats}")
    
    if status == "THREAT":
        status_indicator.config(bg="red")
    else:
        status_indicator.config(bg="green")

def packet_callback(packet):
    global total_packets, threats_detected, is_monitoring
    
    if not is_monitoring:
        return

    # 1. Get Packet Data (IP and Size)
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        packet_size = len(packet)
        location = get_location(src_ip)
        
        # 2. AI Prediction
        status = predict_threat(src_ip, location, packet_size)
        
        total_packets += 1

        # Temporary print to debug
        print(f"IP: {src_ip} | Status: {status}") 

        if packet_size > 1000: 
            status = "THREAT"
            print(f"[!] TEST ALERT: Large packet detected from {src_ip}")
        else:
            status = predict_threat(src_ip, location, packet_size)

        if status == "THREAT":
            threats_detected += 1

            log_threat(src_ip, location, packet_size)
        
            winsound.Beep(1000, 200) # Sound alert
            
            # --- NEW SECURITY LOGIC START ---
            # First, check if the IP is in the safe list
            if not is_whitelisted(src_ip):
                # If it is NOT safe, block it using Windows Firewall
                block_ip(src_ip)
            else:
                # If it is safe, just print a warning in the terminal
                print(f"[*] ALERT: Whitelisted threat detected from {src_ip} (Ignored)")
            # --- NEW SECURITY LOGIC END ---

        # 3. Update GUI (Labels and Graph)
        update_gui(total_packets, threats_detected, status)

# --- 3. GRAPH ANIMATION ---
def update_graph():
    if is_monitoring:
        # Add current packet count to history and refresh the plot
        packet_history.append(total_packets)
        ax.clear()
        ax.plot(packet_history, color='#00ff00', linewidth=2) # Green line
        ax.set_facecolor('#121212') # Dark background for graph
        ax.get_xaxis().set_visible(False) # Hide X-axis for a cleaner look
        canvas.draw()
        
    # Schedule the next update in 1 second
    root.after(1000, update_graph)

# --- 4. BUTTON ACTIONS ---
def start_scan():
    global is_monitoring
    is_monitoring = True
    btn_start.config(state="disabled")
    btn_stop.config(state="normal")
    status_indicator.config(bg="#2ecc71") # Green light
    
    # Run the packet sniffer in a separate thread to keep GUI responsive
    threading.Thread(target=lambda: sniff(prn=packet_callback, store=0), daemon=True).start()
    update_graph()

def stop_scan():
    global is_monitoring
    is_monitoring = False
    btn_start.config(state="normal")
    btn_stop.config(state="disabled")
    status_indicator.config(bg="red") # Red light

# --- 5. GUI DESIGN (Tkinter) ---
root = tk.Tk()
root.title("Global AI IDS Ultimate - 15yo Developer Edition")
root.geometry("600x800")
root.configure(bg="#121212")

# Main Title
tk.Label(root, text="NETWORK SECURITY AI", font=("Arial", 22, "bold"), bg="#121212", fg="white").pack(pady=20)

# Status Visual (Circle/Square)
status_indicator = tk.Frame(root, width=50, height=50, bg="red")
status_indicator.pack(pady=10)

# Statistics Labels
lbl_packets = tk.Label(root, text="Total Packets: 0", font=("Arial", 16), bg="#121212", fg="white")
lbl_packets.pack()

lbl_threats = tk.Label(root, text="Threats Detected: 0", font=("Arial", 18, "bold"), bg="#121212", fg="#ff4444")
lbl_threats.pack(pady=10)

# Matplotlib Figure Integration
fig, ax = plt.subplots(figsize=(5, 3), dpi=80)
fig.patch.set_facecolor('#121212')
ax.set_facecolor('#121212')
ax.tick_params(colors='white')
canvas = FigureCanvasTkAgg(fig, master=root)
canvas.get_tk_widget().pack(pady=10)

# Control Buttons
btn_frame = tk.Frame(root, bg="#121212")
btn_frame.pack(pady=20)

btn_start = tk.Button(btn_frame, text="START SCAN", command=start_scan, bg="#2ecc71", fg="white", font=("Arial", 12, "bold"), width=15)
btn_start.pack(side="left", padx=10)

btn_stop = tk.Button(btn_frame, text="STOP SCAN", command=stop_scan, bg="#e74c3c", fg="white", font=("Arial", 12, "bold"), width=15, state="disabled")
btn_stop.pack(side="left", padx=10)

btn_excel = tk.Button(root, text="Export Excel", command=export_to_excel, bg="green", fg="white")
btn_excel.pack(side="left", padx=10)


print("[*] Testing Firewall Block Feature...") # This will show in terminal
block_ip("8.8.4.4")

root.mainloop()
