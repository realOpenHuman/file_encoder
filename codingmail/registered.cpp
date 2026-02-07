#include <iostream>
#include <fstream>
#include <string>

using namespace std;

// Simple encryption function (XOR with a key)
string encrypt(const string& text, char key = 'K') {
    string result = text;
    for(char& c : result) {
        c ^= key;
    }
    return result;
}

int main() {
    string email, password;

    // Get user input
    cout << "Please enter your email: ";
    getline(cin, email);
    
    cout << "Please enter your password: ";
    getline(cin, password);

    // Encrypt the data
    string encrypted_email = encrypt(email);
    string encrypted_password = encrypt(password);

    // Save to file
    ofstream file("urdata.data", ios::out | ios::binary);
    if(file.is_open()) {
        file << encrypted_email << endl;
        file << encrypted_password << endl;
        file.close();
        cout << "Data saved successfully!" << endl;
    } else {
        cout << "Error: Unable to open file!" << endl;
        return 1;
    }

    return 0;
}