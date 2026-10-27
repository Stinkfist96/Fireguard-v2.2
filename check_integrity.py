import time
import os
try:
    import win32com.client
    shell = win32com.client.Dispatch('Shell.Application')
    out_file = r'C:\Users\Asus\Desktop\integrity_test.txt'
    shell.ShellExecute('cmd.exe', f'/c whoami /groups > "{out_file}"', '', '', 0)
    time.sleep(1.5)
    if os.path.exists(out_file):
        with open(out_file) as f:
            for line in f:
                if 'Mandatory Label' in line:
                    print('Integrity of process spawned via Shell.Application:', line.strip())
        os.remove(out_file)
    else:
        print('Output file not created')
except Exception as e:
    print('Error:', e)
