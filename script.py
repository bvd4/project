import platform
import os
import psutil


# Task 1: OS Fingerprinting  //  بعملو بحدد شو اسم النظام وشو الاصدار تاعو
def os_fingerprinting():
    print("\n--- OS Fingerprinting ---")
    print(f"OS Name: {platform.system()}")
    print(f"OS Version: {platform.version()}")


# Task 2: File Scanner for Security Logs //
# بدك تعرض كل ملفات الفولدر الي انت فيه وبعدها حدد كل الملفات الي بتنتهي ب
# .log
# وطبعا بدك تعرض اسمو وحجمو وبدك تحدد اذا اصغر من ميجا حجمو تخليه small اذا اكبر يكون large
def file_scanner():
    print("\n--- File Scanner (.log) ---")
    current_dir = os.getcwd()
    files = [f for f in os.listdir(current_dir) if f.endswith('.log')]

    if not files:
        print("No .log files found.")
    for file in files:
        file_size = os.path.getsize(file) / (1024 * 1024)  # Convert to MB [cite: 21]
        label = "SMALL" if file_size < 1 else "LARGE"
        print(f"File: {file} | Size: {file_size:.2f} MB | Label: {label}")


# Task 3: Suspicious Process Detector // تعرض كل السيرفيس الشغالة زي كأنك على التاسك ماناجر
def process_detector():
    print("\n--- Suspicious Process Detector ---")
    print(f"{'PID':<10} {'Name':<25} {'Privilege'}")
    for proc in psutil.process_iter(['pid', 'name', 'username']):
        try:
            pid = proc.info['pid']
            name = proc.info['name']
            user = proc.info['username']

            # Check for Admin/Root privileges
            is_admin = "YES (Root/Admin)" if user in ['root', 'SYSTEM', 'Administrator'] else "No"
            print(f"{pid:<10} {name:<25} {is_admin}")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue


# Task 4: Network Connection Monitor //  تحدد شو الشبكة الشغالة وتعرض كل البورتات الفاتحة
def network_monitor():
    print("\n--- Network Connection Monitor ---")
    connections = psutil.net_connections(kind='inet')
    print(f"{'Local Address':<25} {'Port':<10} {'Status'}")
    for conn in connections:
        if conn.status == 'LISTEN':
            print(f"{conn.laddr.ip:<25} {conn.laddr.port:<10} {conn.status}")


# Task 5: Login Activity Analyzer //  بدك تقرأ ملفات تسجيل الدخول
def login_analyzer():
    print("\n--- Login Activity Analyzer ---")
    log_file = "security_log.txt"  # تأكد من وجود هذا الملف للتجربة

    if not os.path.exists(log_file):
        print(f"Error: {log_file} not found.")
        return

    success_count = 0
    failed_count = 0
    failed_ips = {}

    with open(log_file, 'r') as f:
        for line in f:
            if "Success" in line:
                success_count += 1
            elif "Failed" in line:
                failed_count += 1
            # افترضنا أن الـ IP هو الكلمة الأخيرة في السطر كمثال
            ip = line.split()[-1]
            failed_ips[ip] = failed_ips.get(ip, 0) + 1


    print(f"Successful Logins: {success_count}")
    print(f"Failed Logins: {failed_count}")

    print("\nSuspicious IP Addresses (Repeated Failures):")
    for ip, count in failed_ips.items():
        if count > 3:  # حددنا 3 محاولات كمعيار للاشتباه
            print(f"IP: {ip} - Attempts: {count}")


# Main Menu Loop
def main():
    while True:
        print("\n" + "=" * 30)
        print("Security Monitoring Toolkit")
        print("1. OS Fingerprinting")
        print("2. File Scanner")
        print("3. Suspicious Process Detector")
        print("4. Network Connection Monitor")
        print("5. Login Activity Analyzer")
        print("0. Exit")

        choice = input("Select a task: ")

        if choice == '1':
            os_fingerprinting()
        elif choice == '2':
            file_scanner()
        elif choice == '3':
            process_detector()
        elif choice == '4':
            network_monitor()
        elif choice == '5':
            login_analyzer()
        elif choice == '0':
            print("Exiting...")
        else:
            print("Invalid choice, try again.")


if __name__ == "__main__":
    main()