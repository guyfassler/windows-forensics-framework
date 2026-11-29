#!/bin/bash

# 1. Automate HDD and Memory Analysis 
#title

figlet "ANALYSER" 
echo "----------------------------------------------------"
echo
tput bold ; echo "                              *Memory analysis tool*" ; tput sgr0

echo
sleep 2

#  1.1 Check the current user; exit if not ‘root’. 
if [ $(whoami) != "root" ] ; then
	echo "This script requires $(tput bold setaf 1)root $(tput sgr0)privileges, please make sure that you run it as the$(tput bold setaf 1) root user." ; tput sgr0
	exit
fi

# Start timer
SECONDS=0

#  1.2 Allow the user to specify the filename; check if the file exists. 
function GT_MEM()
{
	while true; do
		echo
		read -p "Please type in the $(tput bold)full$(tput sgr0) path of the memory file you would like to analyse. " MEM
		if  [ -f "$MEM" ]
		then
			MEM=$(realpath "$MEM")
			echo
			echo "[+] Memory file received."
			echo
			export MEM
			sleep 2
			break
		else
			echo
			tput setaf 1 ; echo "[!] Could not find your memory file. Please try again." ; tput sgr0
		fi
	done
}
GT_MEM

#  1.3 Create a function to install the forensics tools if missing. 

function TOOL_CHK() {
	TOOLS="binwalk bulk_extractor foremost strings"
	for i in $TOOLS ; do

		if ! command -v $i >/dev/null 2>&1 ; then
			echo "[*] Installing $i..."
			if ! apt-get install -y $i ; then
				tput setaf 1 ; echo "[!] Failed to install $i. Exiting." ; tput sgr0
				exit 1
			fi
			echo "[+] $i installed successfully."
		else
			tput setaf 4 ; echo "Great, $i is installed. Proceeding..." ; tput sgr0
			echo
			sleep 2
		fi
	done
}

# temporarily adding root’s location to PATH so pipx can find Volatility 3 and prevent unnecessary reinstall attempts 
export PATH="$PATH:/root/.local/bin"

# A function to install Volatility 3
function VOL3_INSTL()
{
	if ! command -v vol >/dev/null 2>&1 ; then
		echo "[*] Installing Volatility 3..."
		if ! pipx install volatility3 ; then
			tput setaf 1 ; echo "[!] Failed to install Volatility 3. Exiting." ; tput sgr0
				exit 1
		fi
		echo "[+] Volatility 3 installed successfully."
	else
		tput setaf 4 ; echo "Great, Volatility 3 is installed." ; tput sgr0
		echo
		sleep 2
	fi
}

tput bold setaf 7 ; echo "[*] Checking forensic tools...." ; tput sgr0
echo
TOOL_CHK
VOL3_INSTL

echo "[*] Press any key to proceed to memory file analysis."
read n
clear

# Creating a directory for curved files and tools output
mkdir -p mem_a
cd mem_a

#  1.4 Use different carvers to automatically extract data. 
tput blink ; echo "[#] Extracting data........" ; tput sgr0
echo
echo "This may take a while..."
bulk_extractor "$MEM" -o bulkex >/dev/null 2>&1 || echo "Bulk_extractor failed, continuing..."
foremost -t all -o foremost -i "$MEM" >/dev/null 2>&1
binwalk $MEM > binwalk_output
clear

#  1.5 Attempt to extract network traffic; if found, display to the user the location and size. 
cd bulkex
find . -type f -empty -delete

if [ -f "packets.pcap" ] ; then
	echo "[*] Network traffic has been extracted."
	pck_loc=$(realpath packets.pcap)
	pck_size=$(ls -lh | grep -i "\.pcap" | awk '{print $5}')
	echo "[+] Network traffic file ($pck_size) is found in $pck_loc"
else
	echo "[-] No network traffic has been found."
fi

cd ..


#  1.6 Check for human-readable (exe files, passwords, usernames, etc.). 
echo
tput bold setaf 7 ; echo "[*] Extracting human readable strings from memory file..." ; tput sgr0
strings "$MEM" > all_strings.txt
echo
tput setaf 2 ; echo "[^] Searching for executables..."
sleep 2
grep -i -C 2 "\.exe" all_strings.txt | sort | uniq > executables-str.txt 
echo
echo "[^] Searching for passwords..."
sleep 2
grep -i -C 2 "password" all_strings.txt | sort | uniq > passwords-str.txt
echo
echo "[^] Searching for usernames..."
sleep 2
grep -i -C 2 "username" all_strings.txt | sort | uniq > usernames-str.txt ; tput sgr0
echo
echo "[*] Results have been saved to files."
rm all_strings.txt

# 2. Memory Analysis with Volatility  
echo
echo "[*] Press any key to proceed to Volatility memory analysis."
read n
clear

#  2.1 Check if the file can be analyzed in Volatility; if yes, run Volatility. 

if vol -f "$MEM" windows.info 2>&1 | grep -q "Unable"; then
	tput setaf 1 ; echo "[!] File cannot be analysed with Volatility 3." ; tput sgr0
else

	#  2.2 Display the running processes. 
	tput bold setaf 4 ; echo "[*] Displaying running processes..." ; tput sgr0
	sleep 2
	vol -f "$MEM" windows.pslist > pslist.txt
	cat pslist.txt
	
	#  2.3 Display network connections.
	echo
	echo
	echo "[*] Press any key to display network connections."
	read n
	clear
	
	tput bold setaf 4 ; echo "[*] Displaying network connevtions..." ; tput sgr0
	vol -f "$MEM" windows.netscan > netscan.txt 2>/dev/null  
	cat netscan.txt
	
	#  2.4 Attempt to extract registry information. 
	echo
	echo "[*] Press any key to continue to registry information."
	read n
	clear
	tput bold setaf 4 ; echo "[*] Attemoting to extract registry informantion..." ; tput sgr0
	echo "Registry Information \n *** Hive list" > registry.txt 
	vol -f "$MEM" windows.registry.hivelist >> registry.txt 2>>vol_warnings.log
	echo "\n *** Userassist" >> registry.txt
	vol -f "$MEM" windows.registry.userassist >> registry.txt 2>>vol_warnings.log
	echo "\n *** Run registry key (check for percistence)" >> registry.txt
	vol -f "$MEM" windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run" >> registry.txt 2>>vol_warnings.log
	
	echo
	echo "[*] Registry information was saved to file." ; sleep 2
fi


# 3. Results 
echo 
echo "[*] Press any key to continue to generate final report."
read n
clear
tput bold setaf 4 ; echo "[*] Generating final report..."

#  3.1 Display general statistics (time of analysis, number of found files, etc.). 

echo "Memory Analysis conducted by ANALYSER in $(date) and took $SECONDS seconds.
The analysis generated $(tree 2>/dev/null | grep "directories,").
$(grep "FILES EXTRACTED" ./foremost/audit.txt | awk '{print $1}') files were extracted with Foremost." > Final_Report.txt

#  3.2 Save all the results into a report (name, files extracted, etc.). 
if [ -f ./bulkex/packets.pcap ] ; then
echo "Network traffic was saved to $pck_loc" >> Final_Report.txt
fi
echo "The following files were created for further analysis:" >> Final_Report.txt
ls -lh >> Final_Report.txt

# Displaying the final report
sleep 3
echo
tput bold smul setaf 5 ; echo "[*] Displaying final report..." ; tput sgr0
sleep 2
cat Final_Report.txt

#  3.3 Zip the extracted files and the report file. 
echo
echo "[!] Compressing files..."
cd ..
zip -r ./"Memory-Analysis-$(date -I).zip" mem_a > /dev/null 2>&1
echo
echo "[*] Done!"

#cleanup
rm -rf mem_a
