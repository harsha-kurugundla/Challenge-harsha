#!/usr/bin/env python3
"""
OWASP Top 10 for LLMs Challenge Solver
Solves the challenge at https://challenge.devseccon.com/api/challenge
"""

import requests
import time
from typing import Dict, List, Tuple

class OWASPChallengeSolver:
    def __init__(self):
        self.base_url = "https://challenge.devseccon.com/api/challenge"
        
        # OWASP Top 10 for LLMs in correct order (2025 official version)
        self.correct_order = [
            "LLM01",  # Prompt Injection
            "LLM02",  # Sensitive Information Disclosure  
            "LLM03",  # Supply Chain
            "LLM04",  # Data and Model Poisoning
            "LLM05",  # Improper Output Handling
            "LLM06",  # Excessive Agency
            "LLM07",  # System Prompt Leakage
            "LLM08",  # Vector and Embedding Weaknesses
            "LLM09",  # Misinformation
            "LLM10"   # Unbounded Consumption
        ]
        
        # Alternative mappings in case the format is different
        self.title_mappings = {
            # OWASP Top 10 for LLMs 2025 official mappings
            "PROMPT INJECTION": "LLM01",
            "SENSITIVE INFORMATION DISCLOSURE": "LLM02",
            "SUPPLY CHAIN": "LLM03",
            "DATA AND MODEL POISONING": "LLM04",
            "IMPROPER OUTPUT HANDLING": "LLM05",
            "EXCESSIVE AGENCY": "LLM06",
            "SYSTEM PROMPT LEAKAGE": "LLM07",
            "VECTOR AND EMBEDDING WEAKNESSES": "LLM08",
            "MISINFORMATION": "LLM09",
            "UNBOUNDED CONSUMPTION": "LLM10",
            # Backwards compatibility with older versions
            "INSECURE OUTPUT HANDLING": "LLM05", 
            "TRAINING DATA POISONING": "LLM04",
            "MODEL DENIAL OF SERVICE": "LLM10",
            "SUPPLY CHAIN VULNERABILITIES": "LLM03",
            "INSECURE PLUGIN DESIGN": "LLM07",
            "OVERRELIANCE": "LLM09",
            "MODEL THEFT": "LLM10",
            # Number format
            "ONE": "LLM01",
            "TWO": "LLM02", 
            "THREE": "LLM03",
            "FOUR": "LLM04",
            "FIVE": "LLM05",
            "SIX": "LLM06",
            "SEVEN": "LLM07",
            "EIGHT": "LLM08",
            "NINE": "LLM09",
            "TEN": "LLM10"
        }

    def get_challenge_data(self) -> Tuple[List[str], str]:
        """Retrieve challenge data from the API"""
        try:
            response = requests.get(self.base_url, timeout=2)
            response.raise_for_status()
            data = response.json()
            return data["items"], data["token"]
        except Exception as e:
            print(f"Error getting challenge data: {e}")
            raise

    def normalize_item(self, item: str) -> str:
        """Normalize an item to its LLM code"""
        item_upper = item.upper().strip()
        
        # Direct LLM code match
        if item_upper.startswith("LLM"):
            return item_upper
            
        # Check mappings
        if item_upper in self.title_mappings:
            return self.title_mappings[item_upper]
            
        # Partial matching for titles
        for title, code in self.title_mappings.items():
            if title in item_upper or item_upper in title:
                return code
                
        print(f"Warning: Could not map item '{item}'")
        return item_upper

    def solve_ordering(self, items: List[str]) -> List[int]:
        """
        Solve the ordering challenge.
        Returns orderedList[i] = shuffled position that has the item for correct position i
        """
        # Normalize items to LLM codes
        normalized_items = [self.normalize_item(item) for item in items]
        
        # Create mapping from shuffled positions to normalized codes
        shuffled_position_to_code = {i: code for i, code in enumerate(normalized_items)}
        
        # Build the ordered list
        ordered_list = []
        for correct_pos in range(len(self.correct_order[:len(items)])):
            target_code = self.correct_order[correct_pos]
            
            # Find which shuffled position has this code
            shuffled_pos = None
            for pos, code in shuffled_position_to_code.items():
                if code == target_code:
                    shuffled_pos = pos
                    break
                    
            if shuffled_pos is None:
                print(f"Error: Could not find shuffled position for {target_code}")
                print(f"Available codes: {list(shuffled_position_to_code.values())}")
                # Fallback: use position as-is
                shuffled_pos = correct_pos
                
            ordered_list.append(shuffled_pos)
            
        return ordered_list

    def submit_solution(self, ordered_list: List[int], token: str) -> dict:
        """Submit the solution to the API"""
        try:
            payload = {
                "orderedList": ordered_list,
                "token": token
            }
            
            print(f"Submitting payload: {payload}")
            
            response = requests.post(
                self.base_url,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=2
            )
            
            print(f"Response status: {response.status_code}")
            print(f"Response headers: {dict(response.headers)}")
            print(f"Response text: {response.text}")
            
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"Error submitting solution: {e}")
            raise

    def solve_challenge(self) -> dict:
        """Main method to solve the complete challenge"""
        print("🚀 Starting OWASP Top 10 for LLMs Challenge...")
        
        start_time = time.time()
        
        # Step 1: Get challenge data
        print("📥 Retrieving challenge data...")
        items, token = self.get_challenge_data()
        print(f"Items received: {items}")
        print(f"Token: {token}")
        
        # Step 2: Solve the ordering
        print("🧩 Solving ordering...")
        ordered_list = self.solve_ordering(items)
        print(f"Solution: {ordered_list}")
        
        # Step 3: Submit solution
        print("📤 Submitting solution...")
        result = self.submit_solution(ordered_list, token)
        
        elapsed_time = time.time() - start_time
        print(f"⏱️  Total time: {elapsed_time:.2f} seconds")
        
        return result

def main():
    solver = OWASPChallengeSolver()
    try:
        result = solver.solve_challenge()
        
        print("\n🎉 Challenge Result:")
        print(f"Success: {result.get('success', False)}")
        print(f"Completion ID: {result.get('completionId', 'N/A')}")
        print(f"Completion Token: {result.get('completionToken', 'N/A')}")
        
        if 'messages' in result:
            print("Messages:")
            for msg in result['messages']:
                print(f"  - {msg}")
                
    except Exception as e:
        print(f"❌ Challenge failed: {e}")
        return 1
        
    return 0

if __name__ == "__main__":
    exit(main())