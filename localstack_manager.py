import boto3
import json
import random
import time
from botocore.exceptions import ClientError

class LocalStackManager:
    def __init__(self, endpoint_url='http://localhost:4566', region_name='us-east-1'):
        self.iam = boto3.client('iam', endpoint_url=endpoint_url, region_name=region_name,
                                aws_access_key_id='test', aws_secret_access_key='test')
        self.endpoint_url = endpoint_url
    
    def check_connection(self):
        try:
            self.iam.list_users()
            return True
        except Exception as e:
            print(f"Connection failed: {e}")
            return False

    def clear_all(self):
        """Wipes all users and policies to start fresh."""
        try:
            users = self.iam.list_users()['Users']
            for u in users:
                username = u['UserName']
                # Detach policies
                attached = self.iam.list_attached_user_policies(UserName=username)['AttachedPolicies']
                for p in attached:
                    self.iam.detach_user_policy(UserName=username, PolicyArn=p['PolicyArn'])
                # Delete user
                self.iam.delete_user(UserName=username)
            print("Cleared all users.")
        except Exception as e:
            print(f"Error clearing: {e}")

    def create_policy(self, name, doc):
        try:
            response = self.iam.create_policy(
                PolicyName=name,
                PolicyDocument=json.dumps(doc)
            )
            return response['Policy']['Arn']
        except ClientError as e:
            if e.response['Error']['Code'] == 'EntityAlreadyExists':
                # Return existing ARN
                return f"arn:aws:iam::000000000000:policy/{name}"
            raise e

    def create_user_with_role(self, username, role_type="dev"):
        """
        Creates a user and attaches a policy based on role_type.
        role_type: 'dev', 'admin', 'audit', 'drift_admin', 'drift_exfil'
        """
        try:
            self.iam.create_user(UserName=username)
        except ClientError as e:
            if e.response['Error']['Code'] != 'EntityAlreadyExists':
                raise e

        # Define Policy Docs
        s3_dev_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject"], "Resource": "*"}]
        }
        
        audit_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["cloudtrail:LookupEvents", "config:Describe*"], "Resource": "*"}]
        }
        
        read_only_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "s3:Get*", "iam:List*"], "Resource": "*"}]
        }
        
        power_user_policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ec2:*", "Resource": "*"},
                          {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]
        }
        
        # DRIFT / ANOMALY POLICIES
        excessive_admin = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        }
        
        data_exfil = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "*"}, 
                          {"Effect": "Deny", "Action": "logs:*", "Resource": "*"}] 
        }

        # Select Policy
        if role_type == "dev":
            policy_doc = s3_dev_policy
            policy_name = "DevPolicy"
        elif role_type == "audit":
            policy_doc = audit_policy
            policy_name = "AuditPolicy"
        elif role_type == "read_only":
            policy_doc = read_only_policy
            policy_name = "ReadOnlyPolicy"
        elif role_type == "power_user":
            policy_doc = power_user_policy
            policy_name = "PowerUserPolicy"
        elif role_type == "drift_admin":
            policy_doc = excessive_admin
            policy_name = "ExcessiveAdmin"
        elif role_type == "drift_exfil":
            policy_doc = data_exfil
            policy_name = "DataExfil"
        else:
            policy_doc = s3_dev_policy
            policy_name = "BasicPolicy"

        # Inject Random Noise (safe actions) to prevent perfect duplicates
        # Baseline users: Low noise (5%) to keep them clustered
        if "drift" not in role_type and random.random() < 0.05:
            safe_actions = ["s3:GetBucketLocation", "ec2:DescribeRegions", "sns:ListTopics"]
            extra_action = random.choice(safe_actions)
            current_actions = policy_doc['Statement'][0]['Action']
            if isinstance(current_actions, str): current_actions = [current_actions]
            current_actions.append(extra_action)
            policy_doc['Statement'][0]['Action'] = current_actions
            policy_name += f"_Noise_{random.randint(1,999)}"

        # Drift users: High noise/Uniqueness (100%) to ensure they are outliers
        if "drift" in role_type:
            # Add a random permission to make each drift user unique in the vector space
            # This ensures Isolation Forest sees them as "Isolated" rather than a dense cluster of bad users
            random_actions = ["dynamodb:ListTables", "lambda:ListFunctions", "sqs:ListQueues", "kinesis:ListStreams"]
            extra_action = random.choice(random_actions)
            
            # Add to first statement
            current_actions = policy_doc['Statement'][0]['Action']
            if isinstance(current_actions, str): current_actions = [current_actions]
            current_actions.append(extra_action)
            policy_doc['Statement'][0]['Action'] = current_actions
            policy_name += f"_Drift_{random.randint(1,9999)}"

        policy_arn = self.create_policy(policy_name, policy_doc)

        self.iam.attach_user_policy(UserName=username, PolicyArn=policy_arn)
        return username

    def populate_baseline(self, n=300):
        """Generates predictable normal users."""
        print(f"Generating {n} baseline users (Dev, Audit, ReadOnly, PowerUser)...")
        roles = ["dev", "audit", "read_only", "power_user"]
        for i in range(n):
            role = roles[i % len(roles)] # Cycle through roles
            self.create_user_with_role(f"user_baseline_{i}", role)
    
    def inject_drift(self, n=20):
        """Generates anomalous users."""
        print(f"Injecting {n} drift users...")
        for i in range(n):
            role = "drift_admin" if i % 2 == 0 else "drift_exfil"
            self.create_user_with_role(f"user_drift_{i}", role)

if __name__ == "__main__":
    lm = LocalStackManager()
    if lm.check_connection():
        lm.clear_all()
        lm.populate_baseline(300)
        lm.inject_drift(20)
        print("Done.")
    else:
        print("Could not connect to LocalStack. Is it running?")
