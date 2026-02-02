#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <queue>
#include <deque>
#include <ctime>
#include <iomanip>
#include <algorithm>

// --- Configuration Constants ---
const std::string LOG_FILE = "server.log";
const int K_TOP_IPS = 5;         // Number of top frequent IPs to display
const int TIME_WINDOW = 10;      // Time window in seconds for brute-force check
const int ATTACK_THRESHOLD = 5;  // Max allowed requests per window

// --- Helper Functions ---

// Convert timestamp string (YYYY-MM-DDTHH:MM:SS) to std::time_t
// We reuse a tm struct for efficiency, though strptime/get_time handles parsing.
std::time_t parseTimestamp(const std::string& timestampStr) {
    std::tm tm = {};
    std::istringstream ss(timestampStr);
    // Format: 2025-01-12T10:45:03
    ss >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");
    if (ss.fail()) {
        return 0; // Return epoch 0 on failure
    }
    return std::mktime(&tm);
}

// Data structure to hold IP occurrence for the Min-Heap
struct IPStats {
    std::string ip;
    int count;

    // specific operator for priority_queue (Mean-Heap logic: smallest count at top)
    bool operator>(const IPStats& other) const {
        return count > other.count;
    }
};

class LogParser {
private:
    std::string filename;
    
    // Frequency Tracking: Map IP -> Total Count
    std::unordered_map<std::string, int> ipFrequency;

    // Security Monitor: Map IP -> Deque of timestamps (Sliding Window)
    std::unordered_map<std::string, std::deque<std::time_t>> accessHistory;

public:
    LogParser(const std::string& file) : filename(file) {}

    // Core Processing Loop
    void processLogs() {
        std::ifstream file(filename);
        if (!file.is_open()) {
            std::cerr << "Error: Could not open file " << filename << std::endl;
            return;
        }

        std::cout << "Processing " << filename << "..." << std::endl;

        std::string line;
        while (std::getline(file, line)) {
            parseLine(line);
        }

        file.close();
    }

    // Process a single line: "2025-01-12T10:45:03 192.168.1.12 LOGIN"
    void parseLine(const std::string& line) {
        std::istringstream stream(line);
        std::string timestampStr, ip, action;
        
        // Basic extraction
        if (!(stream >> timestampStr >> ip >> action)) {
            return; // Skip malformed lines
        }

        // 1. Frequency Analysis Update
        ipFrequency[ip]++;

        // 2. Security Check (Brute Force Detection)
        checkSecurityThreat(ip, timestampStr);
    }

    // Sliding Window Logic for Brute Force Detection
    void checkSecurityThreat(const std::string& ip, const std::string& timestampStr) {
        std::time_t currentTime = parseTimestamp(timestampStr);
        if (currentTime == 0) return;

        // Get reference to this IP's access history
        std::deque<std::time_t>& history = accessHistory[ip];

        // Add current timestamp
        history.push_back(currentTime);

        // Remove timestamps that are outside the window (older than TIME_WINDOW)
        // Since logs are chronological, we only need to pop from front.
        while (!history.empty() && (currentTime - history.front() > TIME_WINDOW)) {
            history.pop_front();
        }

        // Check flood condition
        // Note: strictly greater than threshold, or greater-equal depending on req. 
        // Metric: "more than 5 times" -> > 5. Let's stick to size > ATTACK_THRESHOLD.
        if (history.size() > ATTACK_THRESHOLD) {
            std::cout << "[ALERT] Potential Security Threat detected from IP: " 
                      << ip << " at " << timestampStr 
                      << " (" << history.size() << " requests in " << TIME_WINDOW << "s)" 
                      << std::endl;
            
            // Optional: we might want to clear history or limit alerts to avoid log spam,
            // but for a simple monitor, reporting every violation states validity.
            // Determining exactly how to dampen alerts is a further enhancement.
            // For now, we leave the deque as is, so it keeps alerting if attacks persist.
        }
    }

    // Display Top-K IPs using Min-Heap (O(N log K))
    void displayTopK(int k) {
        // Min-Heap to store top K elements. 
        // We use std::greater for underlying container comparison if we just used ints,
        // but with a custom struct, we rely on the operator> defined above.
        // We want the SMALLEST of the top K to be at the top, so we can pop it efficiently.
        // priority_queue<T, vector<T>, Compare>
        // Default is Max-Heap. standard syntax: priority_queue<T, vector<T>, greater<T>> for min-heap
        // But our struct operator> implies "lhs > rhs". 
        // priority_queue pops the largest element.
        // To behave as Min-Heap (pop smallest), we generally use std::greater wrapper 
        // OR define 'operator<' to actually mean 'greater' (confusing), 
        // OR define a custom comparator struct.
        
        // Let's use a lambda or custom comparator for clarity.
        auto comp = [](const IPStats& a, const IPStats& b) {
            return a.count > b.count; // Top will be smallest count (Min-Heap behavior)
        };
        
        std::priority_queue<IPStats, std::vector<IPStats>, decltype(comp)> minHeap(comp);

        for (const auto& entry : ipFrequency) {
            minHeap.push({entry.first, entry.second});
            
            if (minHeap.size() > k) {
                minHeap.pop(); // Remove the IP with the smallest count among the K+1 seen so far
            }
        }

        // Extract elements from heap (they will come out smallest to largest)
        // So we put them in a vector and reverse it for display.
        std::vector<IPStats> topIPs;
        while (!minHeap.empty()) {
            topIPs.push_back(minHeap.top());
            minHeap.pop();
        }
        std::reverse(topIPs.begin(), topIPs.end());

        std::cout << "\n--- Analysis Results ---" << std::endl;
        std::cout << "Top " << k << " Most Frequent IPs:" << std::endl;
        for (const auto& stats : topIPs) {
            std::cout << "IP: " << std::setw(15) << std::left << stats.ip 
                      << " | Requests: " << stats.count << std::endl;
        }
    }
};

int main() {
    // Optimize I/O operations
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);

    LogParser parser(LOG_FILE);
    
    // Phase 1 & 2: Parse and Monitor in real-time
    parser.processLogs();

    // Phase 3: Post-analysis reporting
    parser.displayTopK(K_TOP_IPS);

    return 0;
}
