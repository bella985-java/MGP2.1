# Secure-by-Design & Adversarial Session Analysis (Blue Team)
* For **CS-456**, in completion of **Mini Group Project 2.1**
    * **Done by Makaela Maryanski, Isabella Sullivan, Atlas Middleton, and Adelle Ferris**

# TaskVault
* This is a Flask application on a small scale where users log in and manage their own private tasks. It demonstrates secure server-side session management because the server stores each session and checks it on every request.

## Requirements
* The following must be installed **manually**: 
    * Python 3.9 or newer
    * Git
* The database (`taskvault.db`) is created **automatically** on the first run.

## Setup
* Run these from root for the MGP2.1 repository
    * The following commands are for **Mac and Linux**:
        * `python3 -m venv venv`
        * `source venv/bin/activate`
        * `pip install -r requirements.txt`
        * `cd project`
        * `python app.py`

    * The following commands are for **Windows**:
        * `py -m venv venv`
        * `venv\Scripts\activate`
        * `pip install -r requirements.txt`
        * `cd project`
        * `python app.py`

## Open the application
* Go to http://localhost:5000/login
    * All other pages return 401 until you log in.
    * Press ***Ctrl+C*** in the terminal to stop the server. 

## Test accounts
* Log in to the following accounts for individual execution attempts: 
    * Users:
        * (1) Username: `user1`    -> Password: `user1pass`
        * (2) Username: `user2`    -> Password: `user2pass`
    * Admin: 
        * Username: `admin`        -> Password: `adminpass`

## Operational Testing
* These tests provide insight into the operational ability of our pipeline, to evaluate performance you must activate venv, then run each test file from the project directory.
    * Activate the venv (if it isn't already):
        * `python3 -m venv venv` (**Mac and Linux**)
        * `py -m venv venv`      (**Windows**)
    * Change directory to project:
        * `cd project`
    * Then test each file... each check should print PASS or FAIL and a cumulative count for the pass rate:
        * `python test_auth.py`
        * `python test_access.py`

## How to test each requirement
* Each requirement is marked by R<#>:
    * **R1**: See the accounts above and the section *Test Accounts* and use the different logins, the sid cookie will be a long random string. 
    * **R2**: Set a fake sid cookie and then log in again, it should get replaced. 
    * **R3**: Log out and reuse the old sid, you should get a **401 Error**. 
    * **R4**: Stay idle for over 15 minutes, you should get a **401 Error** again.
    * **R5**: While logged in as `user1`, open `user2`'s task (one of which should be found in */tasks/(4,5 or 6)*). Since you don't have those privileges, you should receive a **403 Error**.
    * **R6**: While logged in as `user1`, open `/admin`, since you don't have those privileges, you should get a **403 Error**. 
    * **R7**: The passwords are stored as hashes in taskvault.db
    * **R8**: In DevTools, the sid cookie should appear as HttpOnly and SameSite=Lax.

## Troubleshooting
* If the instructions above do not work, please read the following to attempt to correct the errors that are being observed:
    * **Reset** the data that are you are using and start again:
        * Delete `project/taskvault.db` and restart the application (`python app.py`)
    * In case of a Mac, **port 5000 may already be in use** due to *AirPlay*:
        * Turn **off** *AirPlay Receiver* in *System Settings* (found in *General* -> *AirDrop & Handoff*)
    * Error **"No module named flask"** is being seen:
        * Activate the venv first and then Flask should work and that error should disappear.