# **DLPS SYSTEM – Data Loss Prevention System**

**Live Website:** https://dlps-system.onrender.com

**GitHub Repository:** https://github.com/RituB0327/DLPS-System

## **About the Project**

The Data Loss Prevention System (DLPS) is a privacy-focused web application designed to help users work with data while maintaining better control over sensitive information.

The project combines secure authentication, an interactive dashboard, data analysis, and privacy-aware chatbot functionality in one platform.

The main idea behind DLPS is to make data analysis easier while reducing unnecessary exposure of confidential information.

## **Key Features**

**1. Secure Authentication**

- User registration and login.
- Passwords stored using secure hashing.
- Additional authentication through WebAuthn and passkeys.
- Supports compatible device authenticators, including Windows Hello.

**2. Interactive Dashboard**

- Upload and view supported datasets.
- Display important data summaries and KPIs.
- Interactive charts and visual representations.
- Filter and explore available information.

**3. Privacy-Aware Data Handling**

- Identifies potentially sensitive columns using predefined rules.
- Helps users review data before using it for analysis.
- Keeps dashboard file processing in the browser.

**4. Analytics Chatbot**

- Answers questions about approved dataset information.
- Supports basic calculations and data summaries.
- Helps users understand their datasets through natural-language questions.
- Operates within the approved data available to it.

**5. Private Data Bot**

- Provides a separate chatbot interface.
- Maintains separation from the approved analytics dataset.

## **Technology Stack**

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Authentication | WebAuthn, Passkeys |
| Password Security | Werkzeug |
| Data Processing | Browser-side JavaScript |
| Charts | Chart.js |
| Deployment | Render |
| Version Control | GitHub |

## **Project Structure**

```text
DLPS-System/
│
├── app.py
├── requirements.txt
├── run.bat
├── .gitignore
│
├── instance/
│   ├── dlps_auth.sqlite3
│   └── secret.key
│
└── templates/
    ├── index.html
    ├── login.html
    ├── passkey.html
    ├── private_bot.html
    └── setup.html
```

## **Installation and Setup**

Follow these steps to run DLPS on your local computer.

**Step 1: Clone the Repository**

```bash
git clone https://github.com/RituB0327/DLPS-System.git
```

**Step 2: Open the Project Folder**

```bash
cd DLPS-System
```

**Step 3: Create a Virtual Environment**

```bash
python -m venv .venv
```

**Step 4: Activate the Virtual Environment**

For Windows:

```bash
.venv\Scripts\activate
```

**Step 5: Install Dependencies**

```bash
pip install -r requirements.txt
```

**Step 6: Start the Application**

```bash
python app.py
```

**Step 7: Open the Application**

Open your browser and visit:

```text
http://localhost:5000
```

## **How to Use DLPS**

**Step 1: Create an Administrator Account**

When opening the application for the first time, visit the initial setup page and create your administrator username and password.

**Step 2: Log In**

Use your registered credentials to access the system.

**Step 3: Complete Passkey Authentication**

Register a compatible device authenticator and use it when prompted during authentication.

**Step 4: Access the Dashboard**

After successful authentication, open the dashboard to explore the available features.

**Step 5: Upload Your Dataset**

Upload a supported Excel, CSV, or text-based PDF file, depending on the functionality available in the application.

**Step 6: Explore Your Data**

Review data summaries, charts, filters, and available dataset information.

**Step 7: Use the Analytics Chatbot**

Ask questions about the approved dataset, such as totals, averages, record counts, and grouped comparisons.

## **Live Deployment**

DLPS is deployed using Render and can be accessed through the following link:

**https://dlps-system.onrender.com**

The online version can be used to explore the application without installing it locally.

Please note that the free hosting plan may spin down after inactivity, resulting in a delay when opening the website. Its temporary filesystem also does not guarantee that SQLite user and passkey records will survive restarts or redeployments.

## **Security and Privacy**

DLPS uses password hashing and WebAuthn-based authentication to improve account security.

Sensitive information screening is based on predefined rules and should be treated as an initial privacy check rather than a complete data loss prevention solution.

The application is an academic prototype and has not been certified as an enterprise-grade security product. Production deployment requires persistent database storage, HTTPS, appropriate access controls, security testing, and regular backups.

## **Current Limitations**

- Sensitive information detection is rule-based.
- Detection may not identify every type of confidential information.
- The analytics chatbot supports predefined data operations rather than unrestricted AI analysis.
- Persistent user and passkey storage requires appropriate database infrastructure.
- Device-based authentication depends on browser and hardware compatibility.

## **Future Scope**

- Advanced machine-learning-based sensitive data detection.
- Improved data masking and protection.
- Role-based access control.
- Centralized database management.
- Detailed activity monitoring and audit logs.
- Advanced analytics and reporting.
- Improved privacy controls for larger organizations.

## **Conclusion**

DLPS was developed to explore how secure authentication, privacy-aware data handling, and interactive analytics can work together in a single application.

The project focuses on making data analysis accessible while encouraging users to be more careful about sensitive information.

**Developed as an academic project by Ritu Bhardwaj.**
