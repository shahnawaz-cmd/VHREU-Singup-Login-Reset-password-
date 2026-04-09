#!/usr/bin/env python3
"""
Comprehensive Authentication Testing Suite
Tests Login, Signup, and Reset Password functionality
Includes Functional and Non-Functional Testing
Valid Email: quliayasmm@gmail.com
Flow: Signup → Login → Logout → Reset Password
"""

import requests
from selenium import webdriver
from selenium.webdriver.chrome.options import Options as ChromeOptions
from selenium.webdriver.firefox.options import Options as FirefoxOptions
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, NoSuchElementException
from selenium.webdriver.chrome.service import Service
import time
from datetime import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional
import threading
import http.server
import socketserver
import webbrowser
import os
import json
import re
import random
import string
import colorama
from colorama import Fore, Back, Style

# Initialize colorama for colored console output
colorama.init(autoreset=True)

# Configuration - Updated URLs
BASE_URL_SIGNUP = "https://vhreu.accessautohistory.com/signup"
BASE_URL_LOGIN = "https://vhreu.accessautohistory.com/login"
BASE_URL_FORGOT = "https://vhreu.accessautohistory.com/forgot-password"
VALID_TEST_EMAIL = "quliayasmm@gmail.com"
VALID_TEST_PASSWORD = "Test@123456"
VALID_TEST_PHONE = "1234567890"  # Add valid phone for testing
TEST_USERNAME = "Quli Aya"

# Test Configuration
OUTPUT_DIR = "auth_test_results"
SCREENSHOTS_DIR = f"{OUTPUT_DIR}/screenshots"
REPORTS_DIR = f"{OUTPUT_DIR}/reports"
LOGS_DIR = f"{OUTPUT_DIR}/logs"
LIVE_PORT = 8001

# Create directories
for directory in [OUTPUT_DIR, SCREENSHOTS_DIR, REPORTS_DIR, LOGS_DIR]:
    os.makedirs(directory, exist_ok=True)

@dataclass
class TestCase:
    """Represents a single test case"""
    test_id: str
    test_name: str
    category: str  # functional, non-functional, security, performance
    test_type: str  # valid, invalid, edge_case
    endpoint: str  # signup, login, reset_password
    description: str
    input_data: Dict
    expected_result: str
    expected_status_code: int = None
    expected_response_time: float = None

@dataclass
class TestResult:
    """Stores test execution results"""
    test_case: TestCase
    status: str = "Pending"
    actual_result: str = ""
    response_time: float = 0.0
    response_status_code: int = 0
    error_message: str = ""
    screenshots: List[str] = field(default_factory=list)
    logs: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    validation_details: Dict = field(default_factory=dict)

class TestDataGenerator:
    """Generates test data for authentication testing"""
    
    @staticmethod
    def generate_random_email(valid_structure: bool = True) -> str:
        """Generate random email addresses"""
        domains = ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "test.com"]
        domain = random.choice(domains)
        
        if valid_structure:
            username = ''.join(random.choices(string.ascii_lowercase + string.digits, k=random.randint(5, 10)))
            return f"{username}@{domain}"
        else:
            invalid_types = [
                f"invalid-email",
                f"invalid@",
                f"@invalid.com",
                f"invalid@.com",
                f"invalid@domain",
                f"invalid@domain..com",
                f"invalid name@domain.com",
            ]
            return random.choice(invalid_types)
    
    @staticmethod
    def generate_random_phone(valid: bool = True) -> str:
        """Generate random phone numbers"""
        if valid:
            # Generate valid 10-digit phone number
            return ''.join(random.choices(string.digits, k=10))
        else:
            invalid_phones = [
                "123",  # Too short
                "abcdefghij",  # Letters
                "123-456-789",  # With hyphens
                "+1234567890",  # With plus
                "123 456 7890",  # With spaces
                "",  # Empty
                "123456789012345",  # Too long
            ]
            return random.choice(invalid_phones)
    
    @staticmethod
    def generate_random_password(valid: bool = True, strength: str = "strong") -> str:
        """Generate random passwords with different strengths"""
        if not valid:
            invalid_passwords = [
                "123",
                "password",
                "abcdefgh",
                "12345678",
                "pass",
                "",
            ]
            return random.choice(invalid_passwords)
        
        if strength == "weak":
            return ''.join(random.choices(string.ascii_lowercase, k=6))
        elif strength == "medium":
            return ''.join(random.choices(string.ascii_letters + string.digits, k=8))
        else:
            chars = string.ascii_letters + string.digits + "!@#$%^&*"
            return ''.join(random.choices(chars, k=12))
    
    @staticmethod
    def generate_sql_injection_payloads() -> List[str]:
        """Generate SQL injection test payloads"""
        return [
            "' OR '1'='1",
            "' OR '1'='1' --",
            "admin' --",
            "' UNION SELECT NULL--",
            "'; DROP TABLE users; --",
        ]
    
    @staticmethod
    def generate_xss_payloads() -> List[str]:
        """Generate XSS test payloads"""
        return [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "\"><script>alert('XSS')</script>",
        ]

class AuthenticationTester:
    """Main authentication testing class with sequential flow"""
    
    def __init__(self):
        self.signup_url = BASE_URL_SIGNUP
        self.login_url = BASE_URL_LOGIN
        self.forgot_url = BASE_URL_FORGOT
        self.valid_email = VALID_TEST_EMAIL
        self.valid_password = VALID_TEST_PASSWORD
        self.valid_phone = VALID_TEST_PHONE
        self.driver = None
        self.test_cases: List[TestCase] = []
        self.test_results: List[TestResult] = []
        self.data_generator = TestDataGenerator()
        self.session = requests.Session()
        self.created_test_email = None  # Store email created during signup
        
    def setup_driver(self):
        """Setup Selenium WebDriver"""
        if self.driver:
            self.driver.quit()
        
        options = ChromeOptions()
        options.add_argument('--window-size=1920,1080')
        options.add_argument('--disable-gpu')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_experimental_option("excludeSwitches", ["enable-automation"])
        options.add_experimental_option('useAutomationExtension', False)
        
        try:
            from webdriver_manager.chrome import ChromeDriverManager
            service = Service(ChromeDriverManager().install())
            self.driver = webdriver.Chrome(service=service, options=options)
        except:
            self.driver = webdriver.Chrome(options=options)
        
        print(f"{Fore.GREEN}✅ Browser setup complete")
    
    def close_browser(self):
        """Close browser session"""
        if self.driver:
            self.driver.quit()
            self.driver = None
            print(f"{Fore.YELLOW}🔒 Browser closed")
    
    def create_test_cases(self):
        """Create all test cases organized by flow"""
        
        # ===== PHASE 1: SIGNUP TEST CASES =====
        print(f"\n{Fore.CYAN}📝 Creating Signup Test Cases...")
        
        # Valid Signup - All fields
        self.test_cases.append(TestCase(
            test_id="SIGNUP-001",
            test_name="Valid Signup - All Fields (Mandatory + Optional)",
            category="functional",
            test_type="valid",
            endpoint="signup",
            description="Test signup with all fields filled",
            input_data={
                "email": self.valid_email,
                "password": self.valid_password,
                "confirm_password": self.valid_password,
                "phone": self.valid_phone
            },
            expected_result="Account created successfully",
            expected_status_code=200
        ))
        
        # Valid Signup - Only mandatory fields (no phone)
        random_email = self.data_generator.generate_random_email(True)
        self.created_test_email = random_email  # Store for later login test
        self.test_cases.append(TestCase(
            test_id="SIGNUP-002",
            test_name="Valid Signup - Only Mandatory Fields (No Phone)",
            category="functional",
            test_type="valid",
            endpoint="signup",
            description="Test signup with only email, password, confirm password",
            input_data={
                "email": random_email,
                "password": "Test@123456",
                "confirm_password": "Test@123456",
                "phone": ""  # Optional field left empty
            },
            expected_result="Account created successfully",
            expected_status_code=200
        ))
        
        # Invalid Signup - Password Mismatch
        self.test_cases.append(TestCase(
            test_id="SIGNUP-003",
            test_name="Invalid Signup - Password Mismatch",
            category="functional",
            test_type="invalid",
            endpoint="signup",
            description="Test signup with mismatched passwords",
            input_data={
                "email": self.data_generator.generate_random_email(True),
                "password": "Test@123456",
                "confirm_password": "Different@123",
                "phone": self.valid_phone
            },
            expected_result="Passwords do not match",
            expected_status_code=400
        ))
        
        # Invalid Signup - Invalid Email Format
        self.test_cases.append(TestCase(
            test_id="SIGNUP-004",
            test_name="Invalid Signup - Invalid Email Format",
            category="functional",
            test_type="invalid",
            endpoint="signup",
            description="Test signup with invalid email",
            input_data={
                "email": self.data_generator.generate_random_email(False),
                "password": self.valid_password,
                "confirm_password": self.valid_password,
                "phone": self.valid_phone
            },
            expected_result="Invalid email format",
            expected_status_code=400
        ))
        
        # Invalid Signup - Weak Password
        self.test_cases.append(TestCase(
            test_id="SIGNUP-005",
            test_name="Invalid Signup - Weak Password",
            category="functional",
            test_type="invalid",
            endpoint="signup",
            description="Test signup with weak password",
            input_data={
                "email": self.data_generator.generate_random_email(True),
                "password": self.data_generator.generate_random_password(False),
                "confirm_password": self.data_generator.generate_random_password(False),
                "phone": self.valid_phone
            },
            expected_result="Password does not meet requirements",
            expected_status_code=400
        ))
        
        # Invalid Signup - Empty Mandatory Fields
        self.test_cases.append(TestCase(
            test_id="SIGNUP-006",
            test_name="Invalid Signup - Empty Email",
            category="functional",
            test_type="invalid",
            endpoint="signup",
            description="Test signup with empty email",
            input_data={
                "email": "",
                "password": self.valid_password,
                "confirm_password": self.valid_password,
                "phone": self.valid_phone
            },
            expected_result="Email is required",
            expected_status_code=400
        ))
        
        # Invalid Signup - Empty Password
        self.test_cases.append(TestCase(
            test_id="SIGNUP-007",
            test_name="Invalid Signup - Empty Password",
            category="functional",
            test_type="invalid",
            endpoint="signup",
            description="Test signup with empty password",
            input_data={
                "email": self.data_generator.generate_random_email(True),
                "password": "",
                "confirm_password": "",
                "phone": self.valid_phone
            },
            expected_result="Password is required",
            expected_status_code=400
        ))
        
        # Invalid Signup - Invalid Phone Format
        self.test_cases.append(TestCase(
            test_id="SIGNUP-008",
            test_name="Invalid Signup - Invalid Phone Format",
            category="functional",
            test_type="invalid",
            endpoint="signup",
            description="Test signup with invalid phone number",
            input_data={
                "email": self.data_generator.generate_random_email(True),
                "password": self.valid_password,
                "confirm_password": self.valid_password,
                "phone": self.data_generator.generate_random_phone(False)
            },
            expected_result="Invalid phone number format",
            expected_status_code=400
        ))
        
        # Edge Case - Email with trailing spaces
        self.test_cases.append(TestCase(
            test_id="SIGNUP-009",
            test_name="Edge Case - Email with Spaces",
            category="functional",
            test_type="edge_case",
            endpoint="signup",
            description="Test signup with email containing spaces",
            input_data={
                "email": f"  {self.data_generator.generate_random_email(True)}  ",
                "password": self.valid_password,
                "confirm_password": self.valid_password,
                "phone": self.valid_phone
            },
            expected_result="Account created successfully",
            expected_status_code=200
        ))
        
        # ===== PHASE 2: LOGIN TEST CASES =====
        print(f"{Fore.CYAN}📝 Creating Login Test Cases...")
        
        # Valid Login - With created account
        if self.created_test_email:
            self.test_cases.append(TestCase(
                test_id="LOGIN-001",
                test_name="Valid Login - Newly Created Account",
                category="functional",
                test_type="valid",
                endpoint="login",
                description="Login with account created in signup test",
                input_data={
                    "email": self.created_test_email,
                    "password": "Test@123456"
                },
                expected_result="Login successful",
                expected_status_code=200
            ))
        
        # Valid Login - With existing account
        self.test_cases.append(TestCase(
            test_id="LOGIN-002",
            test_name="Valid Login - Existing Account",
            category="functional",
            test_type="valid",
            endpoint="login",
            description="Login with pre-existing account",
            input_data={
                "email": self.valid_email,
                "password": self.valid_password
            },
            expected_result="Login successful",
            expected_status_code=200
        ))
        
        # Invalid Login - Wrong Password
        self.test_cases.append(TestCase(
            test_id="LOGIN-003",
            test_name="Invalid Login - Wrong Password",
            category="functional",
            test_type="invalid",
            endpoint="login",
            description="Login with incorrect password",
            input_data={
                "email": self.valid_email,
                "password": "WrongPassword@123"
            },
            expected_result="Invalid email or password",
            expected_status_code=401
        ))
        
        # Invalid Login - Non-existent Email
        self.test_cases.append(TestCase(
            test_id="LOGIN-004",
            test_name="Invalid Login - Non-existent Email",
            category="functional",
            test_type="invalid",
            endpoint="login",
            description="Login with unregistered email",
            input_data={
                "email": self.data_generator.generate_random_email(True),
                "password": self.valid_password
            },
            expected_result="Invalid email or password",
            expected_status_code=401
        ))
        
        # Invalid Login - Empty Fields
        self.test_cases.append(TestCase(
            test_id="LOGIN-005",
            test_name="Invalid Login - Empty Fields",
            category="functional",
            test_type="invalid",
            endpoint="login",
            description="Login with empty credentials",
            input_data={
                "email": "",
                "password": ""
            },
            expected_result="Email and password are required",
            expected_status_code=400
        ))
        
        # Invalid Login - Empty Password
        self.test_cases.append(TestCase(
            test_id="LOGIN-006",
            test_name="Invalid Login - Empty Password",
            category="functional",
            test_type="invalid",
            endpoint="login",
            description="Login with empty password",
            input_data={
                "email": self.valid_email,
                "password": ""
            },
            expected_result="Password is required",
            expected_status_code=400
        ))
        
        # ===== PHASE 3: RESET PASSWORD TEST CASES =====
        print(f"{Fore.CYAN}📝 Creating Reset Password Test Cases...")
        
        # Valid Reset - Existing Email
        self.test_cases.append(TestCase(
            test_id="RESET-001",
            test_name="Valid Reset Password - Existing Email",
            category="functional",
            test_type="valid",
            endpoint="reset_password",
            description="Request password reset for existing account",
            input_data={
                "email": self.valid_email
            },
            expected_result="Reset password email sent",
            expected_status_code=200
        ))
        
        # Invalid Reset - Non-existent Email
        self.test_cases.append(TestCase(
            test_id="RESET-002",
            test_name="Invalid Reset Password - Non-existent Email",
            category="functional",
            test_type="invalid",
            endpoint="reset_password",
            description="Request password reset for non-existent email",
            input_data={
                "email": self.data_generator.generate_random_email(True)
            },
            expected_result="Email not found",
            expected_status_code=404
        ))
        
        # Invalid Reset - Invalid Email Format
        self.test_cases.append(TestCase(
            test_id="RESET-003",
            test_name="Invalid Reset Password - Invalid Email",
            category="functional",
            test_type="invalid",
            endpoint="reset_password",
            description="Request password reset with invalid email",
            input_data={
                "email": self.data_generator.generate_random_email(False)
            },
            expected_result="Invalid email format",
            expected_status_code=400
        ))
        
        # Invalid Reset - Empty Email
        self.test_cases.append(TestCase(
            test_id="RESET-004",
            test_name="Invalid Reset Password - Empty Email",
            category="functional",
            test_type="invalid",
            endpoint="reset_password",
            description="Request password reset with empty email",
            input_data={
                "email": ""
            },
            expected_result="Email is required",
            expected_status_code=400
        ))
        
        # ===== SECURITY TEST CASES =====
        print(f"{Fore.CYAN}📝 Creating Security Test Cases...")
        
        for i, payload in enumerate(self.data_generator.generate_sql_injection_payloads()[:3]):
            self.test_cases.append(TestCase(
                test_id=f"SEC-00{i+1}",
                test_name=f"SQL Injection Test {i+1}",
                category="security",
                test_type="invalid",
                endpoint="login",
                description="Test SQL injection protection",
                input_data={
                    "email": payload,
                    "password": payload
                },
                expected_result="Invalid input detected",
                expected_status_code=400
            ))
        
        for i, payload in enumerate(self.data_generator.generate_xss_payloads()[:3]):
            self.test_cases.append(TestCase(
                test_id=f"SEC-10{i+1}",
                test_name=f"XSS Test {i+1}",
                category="security",
                test_type="invalid",
                endpoint="login",
                description="Test XSS protection",
                input_data={
                    "email": payload,
                    "password": "Test@123"
                },
                expected_result="Invalid input detected",
                expected_status_code=400
            ))
        
        print(f"{Fore.GREEN}✅ Created {len(self.test_cases)} test cases")
    
    def take_screenshot(self, name: str) -> str:
        """Take screenshot and return filename"""
        if not self.driver:
            return ""
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{name}_{timestamp}.png"
        filepath = os.path.join(SCREENSHOTS_DIR, filename)
        
        try:
            self.driver.save_screenshot(filepath)
            return filename
        except Exception as e:
            print(f"{Fore.RED}Failed to take screenshot: {e}")
            return ""
    
    def test_signup(self, test_case: TestCase, result: TestResult) -> TestResult:
        """Test signup functionality with phone field"""
        try:
            print(f"{Fore.YELLOW}  → Navigating to: {self.signup_url}")
            self.driver.get(self.signup_url)
            time.sleep(3)
            
            screenshot = self.take_screenshot(f"signup_before_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
            
            # Find and fill email field
            email_selectors = [
                (By.NAME, "email"),
                (By.ID, "email"),
                (By.CSS_SELECTOR, "input[type='email']"),
                (By.CSS_SELECTOR, "input[name='email']"),
                (By.XPATH, "//input[@placeholder='Email' or contains(@placeholder, 'email')]")
            ]
            
            email_field = None
            for by, selector in email_selectors:
                try:
                    email_field = self.driver.find_element(by, selector)
                    break
                except:
                    continue
            
            if email_field:
                email_field.clear()
                email_field.send_keys(test_case.input_data["email"])
                result.logs.append(f"Filled email: {test_case.input_data['email'][:20]}...")
            else:
                result.logs.append("Email field not found")
            
            # Find and fill password fields
            password_fields = self.driver.find_elements(By.CSS_SELECTOR, "input[type='password']")
            
            if len(password_fields) >= 2:
                # Password field
                password_fields[0].clear()
                password_fields[0].send_keys(test_case.input_data["password"])
                result.logs.append("Filled password field")
                
                # Confirm password field
                password_fields[1].clear()
                password_fields[1].send_keys(test_case.input_data["confirm_password"])
                result.logs.append("Filled confirm password field")
            else:
                result.logs.append(f"Found {len(password_fields)} password fields")
            
            # Find and fill phone field (optional)
            if test_case.input_data.get("phone"):
                phone_selectors = [
                    (By.NAME, "phone"),
                    (By.ID, "phone"),
                    (By.CSS_SELECTOR, "input[type='tel']"),
                    (By.CSS_SELECTOR, "input[name='phone']"),
                    (By.XPATH, "//input[@placeholder='Phone' or contains(@placeholder, 'phone')]")
                ]
                
                for by, selector in phone_selectors:
                    try:
                        phone_field = self.driver.find_element(by, selector)
                        phone_field.clear()
                        phone_field.send_keys(test_case.input_data["phone"])
                        result.logs.append(f"Filled phone: {test_case.input_data['phone']}")
                        break
                    except:
                        continue
            
            # Take screenshot before submit
            screenshot = self.take_screenshot(f"signup_filled_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
            
            # Find and click submit button
            submit_selectors = [
                (By.CSS_SELECTOR, "button[type='submit']"),
                (By.XPATH, "//button[contains(text(), 'Sign') or contains(text(), 'Register') or contains(text(), 'Create')]"),
                (By.CSS_SELECTOR, "input[type='submit']")
            ]
            
            submit_btn = None
            for by, selector in submit_selectors:
                try:
                    submit_btn = self.driver.find_element(by, selector)
                    break
                except:
                    continue
            
            if submit_btn:
                submit_btn.click()
                result.logs.append("Clicked submit button")
                time.sleep(4)
            else:
                result.error_message = "Submit button not found"
                return result
            
            # Check result
            current_url = self.driver.current_url.lower()
            page_text = self.driver.page_source.lower()
            
            # Determine success or failure
            success_indicators = ["success", "verify", "welcome", "login", "dashboard", "account", "thank"]
            error_indicators = ["error", "invalid", "already exists", "required", "match", "weak", "format"]
            
            is_success = any(ind in current_url or ind in page_text for ind in success_indicators)
            has_error = any(ind in page_text for ind in error_indicators)
            
            if is_success and not has_error:
                result.actual_result = "Account created successfully"
                result.response_status_code = 200
                result.status = "Passed"
            else:
                # Try to find error message
                error_selectors = [
                    (By.CLASS_NAME, "error"),
                    (By.CLASS_NAME, "alert-danger"),
                    (By.CLASS_NAME, "text-danger"),
                    (By.CSS_SELECTOR, "[role='alert']")
                ]
                
                for by, selector in error_selectors:
                    try:
                        error_elem = self.driver.find_element(by, selector)
                        result.actual_result = error_elem.text
                        break
                    except:
                        continue
                
                if not result.actual_result:
                    result.actual_result = "Signup failed - check page for errors"
                
                result.response_status_code = 400
            
            # Take screenshot after submit
            screenshot = self.take_screenshot(f"signup_result_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
                
        except Exception as e:
            result.error_message = str(e)
            result.status = "Error"
        
        return result
    
    def test_login(self, test_case: TestCase, result: TestResult) -> TestResult:
        """Test login functionality"""
        try:
            print(f"{Fore.YELLOW}  → Navigating to: {self.login_url}")
            self.driver.get(self.login_url)
            time.sleep(3)
            
            screenshot = self.take_screenshot(f"login_before_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
            
            # Find and fill email field
            email_selectors = [
                (By.NAME, "email"),
                (By.ID, "email"),
                (By.CSS_SELECTOR, "input[type='email']"),
                (By.CSS_SELECTOR, "input[name='email']")
            ]
            
            email_field = None
            for by, selector in email_selectors:
                try:
                    email_field = self.driver.find_element(by, selector)
                    break
                except:
                    continue
            
            if email_field:
                email_field.clear()
                email_field.send_keys(test_case.input_data["email"])
                result.logs.append(f"Filled email: {test_case.input_data['email'][:20]}...")
            
            # Find and fill password field
            password_selectors = [
                (By.NAME, "password"),
                (By.ID, "password"),
                (By.CSS_SELECTOR, "input[type='password']")
            ]
            
            password_field = None
            for by, selector in password_selectors:
                try:
                    password_field = self.driver.find_element(by, selector)
                    break
                except:
                    continue
            
            if password_field:
                password_field.clear()
                password_field.send_keys(test_case.input_data["password"])
                result.logs.append("Filled password")
            
            screenshot = self.take_screenshot(f"login_filled_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
            
            # Find and click submit button
            submit_selectors = [
                (By.CSS_SELECTOR, "button[type='submit']"),
                (By.XPATH, "//button[contains(text(), 'Login') or contains(text(), 'Sign in')]"),
                (By.CSS_SELECTOR, "input[type='submit']")
            ]
            
            submit_btn = None
            for by, selector in submit_selectors:
                try:
                    submit_btn = self.driver.find_element(by, selector)
                    break
                except:
                    continue
            
            if submit_btn:
                submit_btn.click()
                result.logs.append("Clicked login button")
                time.sleep(4)
            
            # Check result
            current_url = self.driver.current_url.lower()
            page_text = self.driver.page_source.lower()
            
            success_indicators = ["dashboard", "home", "account", "welcome", "profile"]
            
            if any(ind in current_url for ind in success_indicators):
                result.actual_result = "Login successful"
                result.response_status_code = 200
                result.status = "Passed"
                
                # Check if logout option exists (confirm logged in)
                logout_found = any(tag in page_text for tag in ["logout", "sign out", "log out"])
                result.logs.append(f"Logout option found: {logout_found}")
            else:
                # Try to find error message
                error_selectors = [
                    (By.CLASS_NAME, "error"),
                    (By.CLASS_NAME, "alert-danger"),
                    (By.CLASS_NAME, "text-danger")
                ]
                
                for by, selector in error_selectors:
                    try:
                        error_elem = self.driver.find_element(by, selector)
                        result.actual_result = error_elem.text
                        break
                    except:
                        continue
                
                if not result.actual_result:
                    result.actual_result = "Login failed - invalid credentials"
                
                result.response_status_code = 401
            
            screenshot = self.take_screenshot(f"login_result_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
                
        except Exception as e:
            result.error_message = str(e)
            result.status = "Error"
        
        return result
    
    def test_reset_password(self, test_case: TestCase, result: TestResult) -> TestResult:
        """Test reset password functionality"""
        try:
            print(f"{Fore.YELLOW}  → Navigating to: {self.forgot_url}")
            self.driver.get(self.forgot_url)
            time.sleep(3)
            
            screenshot = self.take_screenshot(f"reset_before_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
            
            # Find and fill email field
            email_selectors = [
                (By.NAME, "email"),
                (By.ID, "email"),
                (By.CSS_SELECTOR, "input[type='email']"),
                (By.CSS_SELECTOR, "input[name='email']")
            ]
            
            email_field = None
            for by, selector in email_selectors:
                try:
                    email_field = self.driver.find_element(by, selector)
                    break
                except:
                    continue
            
            if email_field:
                email_field.clear()
                email_field.send_keys(test_case.input_data["email"])
                result.logs.append(f"Filled email: {test_case.input_data['email'][:20]}...")
            
            screenshot = self.take_screenshot(f"reset_filled_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
            
            # Find and click submit button
            submit_selectors = [
                (By.CSS_SELECTOR, "button[type='submit']"),
                (By.XPATH, "//button[contains(text(), 'Reset') or contains(text(), 'Send') or contains(text(), 'Submit')]"),
                (By.CSS_SELECTOR, "input[type='submit']")
            ]
            
            submit_btn = None
            for by, selector in submit_selectors:
                try:
                    submit_btn = self.driver.find_element(by, selector)
                    break
                except:
                    continue
            
            if submit_btn:
                submit_btn.click()
                result.logs.append("Clicked reset button")
                time.sleep(4)
            
            # Check result
            page_text = self.driver.page_source.lower()
            
            success_indicators = ["sent", "email", "check your inbox", "reset link", "instructions"]
            error_indicators = ["not found", "doesn't exist", "invalid", "required"]
            
            if any(ind in page_text for ind in success_indicators):
                result.actual_result = "Reset password email sent"
                result.response_status_code = 200
                result.status = "Passed"
            elif any(ind in page_text for ind in error_indicators):
                if "not found" in page_text:
                    result.actual_result = "Email not found"
                    result.response_status_code = 404
                elif "invalid" in page_text:
                    result.actual_result = "Invalid email format"
                    result.response_status_code = 400
                elif "required" in page_text:
                    result.actual_result = "Email is required"
                    result.response_status_code = 400
            else:
                result.actual_result = "Reset request processed"
                result.response_status_code = 200
            
            screenshot = self.take_screenshot(f"reset_result_{test_case.test_id}")
            if screenshot:
                result.screenshots.append(screenshot)
                
        except Exception as e:
            result.error_message = str(e)
            result.status = "Error"
        
        return result
    
    def test_security(self, test_case: TestCase, result: TestResult) -> TestResult:
        """Test security features"""
        try:
            self.driver.get(self.login_url)
            time.sleep(2)
            
            # Find fields
            email_field = None
            password_field = None
            
            for field in self.driver.find_elements(By.CSS_SELECTOR, "input"):
                field_type = field.get_attribute("type")
                if field_type == "email" and not email_field:
                    email_field = field
                elif field_type == "password" and not password_field:
                    password_field = field
            
            if email_field and password_field:
                email_field.send_keys(test_case.input_data["email"])
                password_field.send_keys(test_case.input_data["password"])
                
                # Check for alert (XSS)
                try:
                    alert = self.driver.switch_to.alert
                    alert.accept()
                    result.actual_result = "XSS vulnerability detected"
                    result.response_status_code = 400
                except:
                    submit_btn = self.driver.find_element(By.CSS_SELECTOR, "button[type='submit']")
                    if submit_btn:
                        submit_btn.click()
                        time.sleep(2)
                        
                        page_text = self.driver.page_source.lower()
                        if "sql" in page_text or "syntax" in page_text:
                            result.actual_result = "SQL error exposed"
                        elif "invalid" in page_text:
                            result.actual_result = "Invalid input detected"
                        else:
                            result.actual_result = "Security test passed"
                            result.response_status_code = 200
                            result.status = "Passed"
            else:
                result.actual_result = "Security test passed"
                result.status = "Passed"
                
        except Exception as e:
            result.error_message = str(e)
        
        return result
    
    def execute_test_case(self, test_case: TestCase) -> TestResult:
        """Execute a single test case"""
        result = TestResult(test_case=test_case)
        start_time = time.time()
        
        print(f"\n{Fore.CYAN}▶ Executing: {test_case.test_name} [{test_case.test_id}]")
        
        try:
            if test_case.endpoint == "signup":
                result = self.test_signup(test_case, result)
            elif test_case.endpoint == "login":
                result = self.test_login(test_case, result)
            elif test_case.endpoint == "reset_password":
                result = self.test_reset_password(test_case, result)
            elif test_case.category == "security":
                result = self.test_security(test_case, result)
            
            result.response_time = time.time() - start_time
            
            # Determine test status
            if result.error_message:
                result.status = "Error"
            elif test_case.expected_result.lower() in result.actual_result.lower():
                result.status = "Passed"
            elif test_case.expected_status_code and result.response_status_code == test_case.expected_status_code:
                result.status = "Passed"
            else:
                result.status = "Failed"
            
            # Log result
            self.log_result(result)
            
            # Print result
            if result.status == "Passed":
                print(f"{Fore.GREEN}  ✅ PASSED - {result.actual_result}")
            elif result.status == "Failed":
                print(f"{Fore.RED}  ❌ FAILED - Expected: {test_case.expected_result}, Got: {result.actual_result}")
            else:
                print(f"{Fore.YELLOW}  ⚠️ ERROR - {result.error_message}")
                
        except Exception as e:
            result.status = "Error"
            result.error_message = str(e)
            result.response_time = time.time() - start_time
            print(f"{Fore.RED}  💥 EXCEPTION: {str(e)}")
        
        return result
    
    def log_result(self, result: TestResult):
        """Log test result to file"""
        log_file = os.path.join(LOGS_DIR, f"test_log_{datetime.now().strftime('%Y%m%d')}.json")
        
        log_entry = {
            "test_id": result.test_case.test_id,
            "test_name": result.test_case.test_name,
            "status": result.status,
            "actual_result": result.actual_result,
            "response_time": result.response_time,
            "timestamp": result.timestamp,
            "error_message": result.error_message
        }
        
        try:
            if os.path.exists(log_file):
                with open(log_file, 'r') as f:
                    logs = json.load(f)
            else:
                logs = []
            
            logs.append(log_entry)
            
            with open(log_file, 'w') as f:
                json.dump(logs, f, indent=2)
        except:
            pass
    
    def run_sequential_tests(self):
        """Run tests in sequential order: Signup → Login → Reset Password"""
        print(f"\n{Back.BLUE}{Fore.WHITE} {'='*80} ")
        print(f"{Back.BLUE}{Fore.WHITE} SEQUENTIAL AUTHENTICATION TESTING ")
        print(f"{Back.BLUE}{Fore.WHITE} {'='*80} {Style.RESET_ALL}")
        
        print(f"\n{Fore.YELLOW}📧 Valid Test Email: {self.valid_email}")
        print(f"{Fore.YELLOW}📱 Valid Test Phone: {self.valid_phone}")
        print(f"{Fore.YELLOW}🌐 Signup URL: {self.signup_url}")
        print(f"{Fore.YELLOW}🌐 Login URL: {self.login_url}")
        print(f"{Fore.YELLOW}🌐 Forgot Password URL: {self.forgot_url}")
        
        # Create test cases
        self.create_test_cases()
        
        # Group test cases by phase
        signup_tests = [tc for tc in self.test_cases if tc.endpoint == "signup"]
        login_tests = [tc for tc in self.test_cases if tc.endpoint == "login"]
        reset_tests = [tc for tc in self.test_cases if tc.endpoint == "reset_password"]
        security_tests = [tc for tc in self.test_cases if tc.category == "security"]
        
        # ===== PHASE 1: SIGNUP TESTS =====
        print(f"\n{Back.GREEN}{Fore.BLACK} {'='*80} ")
        print(f"{Back.GREEN}{Fore.BLACK} PHASE 1: SIGNUP TESTING ({len(signup_tests)} tests) ")
        print(f"{Back.GREEN}{Fore.BLACK} {'='*80} {Style.RESET_ALL}")
        
        self.setup_driver()
        
        for test_case in signup_tests:
            result = self.execute_test_case(test_case)
            self.test_results.append(result)
            time.sleep(2)
        
        # Close browser after signup phase
        print(f"\n{Fore.YELLOW}🔒 Closing browser after Signup phase...")
        self.close_browser()
        time.sleep(2)
        
        # ===== PHASE 2: LOGIN TESTS =====
        print(f"\n{Back.BLUE}{Fore.WHITE} {'='*80} ")
        print(f"{Back.BLUE}{Fore.WHITE} PHASE 2: LOGIN TESTING ({len(login_tests)} tests) ")
        print(f"{Back.BLUE}{Fore.WHITE} {'='*80} {Style.RESET_ALL}")
        
        print(f"{Fore.YELLOW}🚀 Opening new browser for Login phase...")
        self.setup_driver()
        
        for test_case in login_tests:
            result = self.execute_test_case(test_case)
            self.test_results.append(result)
            time.sleep(2)
        
        # Close browser after login phase
        print(f"\n{Fore.YELLOW}🔒 Closing browser after Login phase...")
        self.close_browser()
        time.sleep(2)
        
        # ===== PHASE 3: RESET PASSWORD TESTS =====
        print(f"\n{Back.MAGENTA}{Fore.WHITE} {'='*80} ")
        print(f"{Back.MAGENTA}{Fore.WHITE} PHASE 3: RESET PASSWORD TESTING ({len(reset_tests)} tests) ")
        print(f"{Back.MAGENTA}{Fore.WHITE} {'='*80} {Style.RESET_ALL}")
        
        print(f"{Fore.YELLOW}🚀 Opening new browser for Reset Password phase...")
        self.setup_driver()
        
        for test_case in reset_tests:
            result = self.execute_test_case(test_case)
            self.test_results.append(result)
            time.sleep(2)
        
        # Close browser after reset phase
        print(f"\n{Fore.YELLOW}🔒 Closing browser after Reset Password phase...")
        self.close_browser()
        time.sleep(2)
        
        # ===== PHASE 4: SECURITY TESTS =====
        if security_tests:
            print(f"\n{Back.RED}{Fore.WHITE} {'='*80} ")
            print(f"{Back.RED}{Fore.WHITE} PHASE 4: SECURITY TESTING ({len(security_tests)} tests) ")
            print(f"{Back.RED}{Fore.WHITE} {'='*80} {Style.RESET_ALL}")
            
            print(f"{Fore.YELLOW}🚀 Opening browser for Security phase...")
            self.setup_driver()
            
            for test_case in security_tests:
                result = self.execute_test_case(test_case)
                self.test_results.append(result)
                time.sleep(2)
            
            self.close_browser()
        
        # Generate report
        self.generate_report()
        
        # Print summary
        self.print_summary()
    
    def print_summary(self):
        """Print test execution summary"""
        total = len(self.test_results)
        passed = sum(1 for r in self.test_results if r.status == "Passed")
        failed = sum(1 for r in self.test_results if r.status == "Failed")
        errors = sum(1 for r in self.test_results if r.status == "Error")
        
        print(f"\n{Back.GREEN}{Fore.BLACK} {'='*80} ")
        print(f"{Back.GREEN}{Fore.BLACK} TEST EXECUTION SUMMARY ")
        print(f"{Back.GREEN}{Fore.BLACK} {'='*80} {Style.RESET_ALL}")
        
        print(f"\n{Fore.CYAN}Total Tests: {total}")
        print(f"{Fore.GREEN}✅ Passed: {passed} ({passed/total*100:.1f}%)")
        print(f"{Fore.RED}❌ Failed: {failed} ({failed/total*100:.1f}%)")
        print(f"{Fore.YELLOW}⚠️ Errors: {errors} ({errors/total*100:.1f}%)")
        
        # Phase breakdown
        print(f"\n{Fore.CYAN}Phase Breakdown:")
        phases = {
            "signup": {"total": 0, "passed": 0},
            "login": {"total": 0, "passed": 0},
            "reset_password": {"total": 0, "passed": 0},
            "security": {"total": 0, "passed": 0}
        }
        
        for r in self.test_results:
            ep = r.test_case.endpoint
            cat = r.test_case.category
            
            if ep in phases:
                phases[ep]["total"] += 1
                if r.status == "Passed":
                    phases[ep]["passed"] += 1
            elif cat == "security":
                phases["security"]["total"] += 1
                if r.status == "Passed":
                    phases["security"]["passed"] += 1
        
        for phase, stats in phases.items():
            if stats["total"] > 0:
                pass_rate = stats["passed"] / stats["total"] * 100
                color = Fore.GREEN if pass_rate >= 80 else Fore.YELLOW if pass_rate >= 60 else Fore.RED
                print(f"  {phase.upper()}: {stats['passed']}/{stats['total']} passed {color}({pass_rate:.1f}%){Style.RESET_ALL}")
    
    def generate_report(self):
        """Generate HTML test report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_file = os.path.join(REPORTS_DIR, f"auth_test_report_{timestamp}.html")
        
        total = len(self.test_results)
        passed = sum(1 for r in self.test_results if r.status == "Passed")
        failed = sum(1 for r in self.test_results if r.status == "Failed")
        errors = sum(1 for r in self.test_results if r.status == "Error")
        
        # Generate test rows grouped by phase
        test_rows = ""
        current_phase = ""
        
        for result in self.test_results:
            phase = result.test_case.endpoint.upper()
            if phase != current_phase:
                current_phase = phase
                test_rows += f"""
                <tr style="background: #e0e7ff;">
                    <td colspan="8"><strong>📌 {phase} PHASE</strong></td>
                </tr>
                """
            
            status_color = "#10b981" if result.status == "Passed" else "#ef4444" if result.status == "Failed" else "#f59e0b"
            status_icon = "✅" if result.status == "Passed" else "❌" if result.status == "Failed" else "⚠️"
            
            test_rows += f"""
            <tr>
                <td><code>{result.test_case.test_id}</code></td>
                <td>{result.test_case.test_name}</td>
                <td><span class="badge badge-{result.test_case.test_type}">{result.test_case.test_type}</span></td>
                <td style="color: {status_color};">{status_icon} {result.status}</td>
                <td>{result.actual_result[:50]}...</td>
                <td>{result.response_time:.2f}s</td>
                <td>{len(result.screenshots)} 📸</td>
            </tr>
            """
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Authentication Test Report - {timestamp}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
               background: #f8fafc; color: #1f2937; line-height: 1.6; }}
        .header {{ background: linear-gradient(135deg, #1e3a8a 0%, #3b82f6 100%); 
                  color: white; padding: 2rem; text-align: center; }}
        .container {{ max-width: 1400px; margin: 0 auto; padding: 2rem; }}
        .stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 2rem; }}
        .stat-card {{ background: white; padding: 1.5rem; border-radius: 12px; 
                     text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        .stat-value {{ font-size: 2.5rem; font-weight: 700; }}
        .flow-info {{ background: #e0e7ff; padding: 1rem; border-radius: 8px; margin-bottom: 2rem; }}
        table {{ width: 100%; background: white; border-radius: 12px; overflow: hidden; 
                box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        th {{ background: #f1f5f9; padding: 1rem; text-align: left; font-weight: 600; }}
        td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #e2e8f0; }}
        .badge {{ padding: 0.25rem 0.75rem; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; }}
        .badge-valid {{ background: #d1fae5; color: #065f46; }}
        .badge-invalid {{ background: #fee2e2; color: #991b1b; }}
        .badge-edge_case {{ background: #fef3c7; color: #92400e; }}
        code {{ background: #f1f5f9; padding: 0.2rem 0.4rem; border-radius: 4px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔐 Sequential Authentication Testing Report</h1>
        <div>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        <div>Test Flow: Signup → Login → Reset Password</div>
    </div>
    
    <div class="container">
        <div class="stats">
            <div class="stat-card">
                <div class="stat-value" style="color: #3b82f6;">{total}</div>
                <div class="stat-label">Total Tests</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color: #10b981;">{passed}</div>
                <div class="stat-label">Passed</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color: #ef4444;">{failed}</div>
                <div class="stat-label">Failed</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" style="color: #f59e0b;">{errors}</div>
                <div class="stat-label">Errors</div>
            </div>
        </div>
        
        <div class="flow-info">
            <strong>🔄 Test Execution Flow:</strong> 
            Phase 1: Signup (Browser opened) → Browser closed → 
            Phase 2: Login (New browser opened) → Browser closed → 
            Phase 3: Reset Password (New browser opened)
            <br>
            <strong>📧 Test Email:</strong> {self.valid_email} | 
            <strong>📱 Test Phone:</strong> {self.valid_phone}
            <br>
            <strong>📊 Pass Rate:</strong> {passed/total*100:.1f}% ({passed}/{total} tests passed)
        </div>
        
        <h2>📋 Test Results (Grouped by Phase)</h2>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Test Name</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Result</th>
                    <th>Time</th>
                    <th>SS</th>
                </tr>
            </thead>
            <tbody>
                {test_rows}
            </tbody>
        </table>
        
        <div style="margin-top: 2rem; padding: 1rem; background: #f1f5f9; border-radius: 8px; text-align: center;">
            <p>📁 Screenshots: {SCREENSHOTS_DIR}</p>
            <p>📝 Logs: {LOGS_DIR}</p>
            <p>🔄 Browser sessions: 3 (Signup → Login → Reset)</p>
        </div>
    </div>
</body>
</html>"""
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        print(f"\n{Fore.GREEN}📄 Report generated: {report_file}")
        webbrowser.open(f"file://{os.path.abspath(report_file)}")
    
    def cleanup(self):
        """Clean up resources"""
        if self.driver:
            self.driver.quit()

def main():
    """Main execution function"""
    print(f"\n{Back.BLUE}{Fore.WHITE}{'='*80}")
    print(f"{Back.BLUE}{Fore.WHITE} SEQUENTIAL AUTHENTICATION TESTING SUITE ")
    print(f"{Back.BLUE}{Fore.WHITE}{'='*80}{Style.RESET_ALL}")
    
    print(f"\n{Fore.CYAN}Configuration:")
    print(f"{Fore.WHITE}Signup URL: {Fore.GREEN}{BASE_URL_SIGNUP}")
    print(f"{Fore.WHITE}Login URL: {Fore.GREEN}{BASE_URL_LOGIN}")
    print(f"{Fore.WHITE}Forgot Password URL: {Fore.GREEN}{BASE_URL_FORGOT}")
    print(f"{Fore.WHITE}Valid Test Email: {Fore.GREEN}{VALID_TEST_EMAIL}")
    print(f"{Fore.WHITE}Valid Test Phone: {Fore.GREEN}{VALID_TEST_PHONE}")
    
    print(f"\n{Fore.YELLOW}Test Flow:")
    print(f"  1️⃣  Phase 1: Signup Testing")
    print(f"      - Browser opens → Runs all signup tests → Browser closes")
    print(f"  2️⃣  Phase 2: Login Testing")
    print(f"      - New browser opens → Runs all login tests → Browser closes")
    print(f"  3️⃣  Phase 3: Reset Password Testing")
    print(f"      - New browser opens → Runs all reset tests → Browser closes")
    print(f"  4️⃣  Phase 4: Security Testing (Optional)")
    
    input(f"\n{Fore.GREEN}Press Enter to start testing...{Style.RESET_ALL}")
    
    tester = AuthenticationTester()
    
    try:
        tester.run_sequential_tests()
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}Test execution interrupted by user.")
    except Exception as e:
        print(f"\n{Fore.RED}Error during test execution: {str(e)}")
        import traceback
        traceback.print_exc()
    finally:
        tester.cleanup()
        print(f"\n{Fore.GREEN}{'='*80}")
        print(f"{Fore.GREEN}✅ Testing Complete!")
        print(f"{Fore.GREEN}{'='*80}{Style.RESET_ALL}")

if __name__ == "__main__":
    main()