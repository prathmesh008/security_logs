# Log Analytics & Security Monitor (C++)

## Project Overview
This project is a high-performance log analysis tool designed to efficiently process server logs, identify high-traffic IP addresses, and detect potential security threats (brute-force attacks) in real-time. It is built using modern C++ (C++17) and relies solely on standard STL containers for maximum portability and performance.

## Core Features
1.  **Log Parsing**: efficiently reads large log files line-by-line using `std::ifstream` to minimize memory usage.
2.  **Top-K Heavy Hitters**: Identifies the most frequent IP addresses using a Hash Map (`std::unordered_map`) for counting and a Min-Heap (`std::priority_queue`) for retrieving the top K elements in $O(N \log K)$.
3.  **Brute-Force Detection**: Implements a sliding time window mechanism per IP to flag suspicious activity (e.g., >5 failed logins in 10 seconds).

## Data structures & Algorithms

### 1. Frequency Analysis (Top-K IPs)
*   **Data Structure**: `std::unordered_map<string, int>`
*   **Purpose**: Stores the frequency count of every IP address encountered.
*   **Reasoning**: Provides $O(1)$ average time complexity for insertions and lookups.
*   **Top-K Extraction**: 
    *   We use a **Min-Heap** of size `K`.
    *   Iterate through the map. If the heap size < K, push the element.
    *   If heap is full and the current element's count > top of heap, pop the min and push the new element.
    *   **Time Complexity**: $O(N \log K)$, which is much faster than sorting all entries ($O(N \log N)$) when $K \ll N$.

### 2. Security Monitor (Sliding Window)
*   **Data Structure**: `std::unordered_map<string, std::deque<time_t>>`
*   **Purpose**: Stores timestamps of recent requests for each IP.
*   **Reasoning**: 
    *   `std::deque` allows efficient removal from the front ($O(1)$) as old timestamps fall out of the window.
    *   We maintain a window of `WINDOW_SIZE` (e.g., 10 seconds).
    *   If the deque size exceeds the `THRESHOLD` (e.g., 5 requests), we trigger an alert.
*   **Time Complexity**: Amortized $O(1)$ per log entry processing.

## Complexity Analysis
*   **Time Complexity**: $O(N \log K)$ where $N$ is the number of log lines and $K$ is the number of top IPs to find.
*   **Space Complexity**: $O(U + W)$, where $U$ is the number of unique IP addresses and $W$ is the maximum number of active requests in the time windows.

## How to Run

### 1. Generate Test Data
Use the provided Python script to generate a dummy `server.log` file.
```bash
python3 generate_logs.py
```

### 2. Compile
```bash
g++ -std=c++17 main.cpp -o log_monitor
```

### 3. Run
```bash
./log_monitor
```

## Sample Output
```text
Processing server.log...
[ALERT] Potential Brute Force: 192.168.1.100 triggered at 2025-01-12T10:45:05
[ALERT] Potential Brute Force: 192.168.1.100 triggered at 2025-01-12T10:45:06
...
--- Analysis Results ---
Top 5 Active IPs:
1. 192.168.1.100 - 850 requests
2. 192.168.1.5 - 120 requests
3. 192.168.1.12 - 110 requests
...
```
