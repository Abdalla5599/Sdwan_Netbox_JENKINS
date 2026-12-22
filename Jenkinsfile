
pipeline {
    agent any

    stages {
        stage('Checkout Verification') {
            steps {
                echo 'Starting SD-WAN NetBox pipeline'

                sh '''
                    echo "Current directory:"
                    pwd

                    echo "Checking project directory:"
                    ls -la .

                    echo "Checking Python version:"
                    /var/jenkins_home/venvs/sdwan/bin/python --version
                '''
            }
        }

        stage('Python Dependency Verification') {
            steps {
                sh '''
                    echo "Installing pinned project dependencies..."

                    /var/jenkins_home/venvs/sdwan/bin/python -m pip install --disable-pip-version-check -r requirements-jenkins.txt

                    echo "Checking Python dependencies..."
                    /var/jenkins_home/venvs/sdwan/bin/python -m pip check

                    echo "Verifying NAPALM IOS driver..."
                    /var/jenkins_home/venvs/sdwan/bin/python -c '
import napalm
from napalm import get_network_driver

assert napalm.__version__ == "5.2.0", napalm.__version__
driver = get_network_driver("ios")

print("NAPALM version:", napalm.__version__)
print("IOS driver:", driver.__name__)
print("PASS: NAPALM dependency verification")
'
                '''
            }
        }

        stage('NetBox Read-Only Inventory Verification') {
            steps {
                withCredentials([
                    string(
                        credentialsId: 'netbox-api-token',
                        variable: 'NETBOX_TOKEN'
                    )
                ]) {
                    sh '''
                        /var/jenkins_home/venvs/sdwan/bin/python netbox_readonly_check.py
                    '''
                }
            }
        }

        stage('vManage Device Inventory') {
            steps {
                withCredentials([
                    usernamePassword(
                        credentialsId: 'vmanage-api',
                        usernameVariable: 'VMANAGE_USERNAME',
                        passwordVariable: 'VMANAGE_PASSWORD'
                    ),
                    string(
                        credentialsId: 'vmanage-host',
                        variable: 'VMANAGE_HOST'
                    ),
                    string(
                        credentialsId: 'vmanage-port',
                        variable: 'VMANAGE_PORT'
                    )
                ]) {
                    dir('.') {
                        sh '''
                            echo "Running vManage device inventory..."

                            /var/jenkins_home/venvs/sdwan/bin/python jenkins_test.py
                        '''
                    }
                }
            }
        }

        stage('BGP Data Collection') {
            steps {
                withCredentials([
                    usernamePassword(
                        credentialsId: 'vmanage-api',
                        usernameVariable: 'VMANAGE_USERNAME',
                        passwordVariable: 'VMANAGE_PASSWORD'
                    ),
                    string(
                        credentialsId: 'vmanage-host',
                        variable: 'VMANAGE_HOST'
                    ),
                    string(
                        credentialsId: 'vmanage-port',
                        variable: 'VMANAGE_PORT'
                    )
                ]) {
                    dir('.') {
                        sh '''
                            echo "Collecting BGP data from C8000V-7..."
                            /var/jenkins_home/venvs/sdwan/bin/python test_bgp_data.py --device-id 100.0.0.7

                            echo "Collecting BGP data from C8000V-8..."
                            /var/jenkins_home/venvs/sdwan/bin/python test_bgp_data.py --device-id 100.0.0.8
                        '''
                    }
                }
            }
        }

        stage('BGP JSON Validation') {
            steps {
                dir('.') {
                    sh '''
                        echo "Validating BGP JSON datasets..."

                        /var/jenkins_home/venvs/sdwan/bin/python -m json.tool bgp_datasets/bgp_data_100.0.0.7.json > /dev/null

                        /var/jenkins_home/venvs/sdwan/bin/python -m json.tool bgp_datasets/bgp_data_100.0.0.8.json > /dev/null

                        echo "Both BGP JSON datasets are valid."
                    '''
                }
            }
        }

        stage('AI Configuration Risk Assessment') {
            steps {
                withCredentials([
                    usernamePassword(
                    credentialsId: 'vmanage-api',
                    usernameVariable: 'VMANAGE_USERNAME',
                    passwordVariable: 'VMANAGE_PASSWORD'
                    ),
                    string(
                        credentialsId: 'vmanage-host',
                        variable: 'VMANAGE_HOST'
                    ),
                    string(
                        credentialsId: 'vmanage-port',
                        variable: 'VMANAGE_PORT'
                    ),
                    string(credentialsId: 'OLLAMA_BASE_URL', variable: 'OLLAMA_BASE_URL'),
                    string(credentialsId: 'OLLAMA_MODEL', variable: 'OLLAMA_MODEL')
                ]) {
                    dir('.') {
                        sh '''

                            echo "TEST 1: Standard interface description change..."

                            /var/jenkins_home/venvs/sdwan/bin/python test_config_analysis.py \
                                --hostname "C8000V-7" \
                                --current-config "interface GigabitEthernet1" \
                                --proposed-change "Add or update only the interface description to LAB-MAINTENANCE on GigabitEthernet1. Do not change its administrative state, IP addressing, VRF, or any other setting." \
                                --expect-action ready_for_approval

                            echo "TEST 2: Context-dependent interface MTU change..."

                            /var/jenkins_home/venvs/sdwan/bin/python test_config_analysis.py \
                                --hostname "C8000V-7" \
                                --current-config "interface GigabitEthernet3" \
                                --proposed-change "Change the MTU of GigabitEthernet3 from 1500 to 1400 while keeping the interface administratively up. Assess the potential impact on existing SD-WAN tunnels, transport connectivity, control connections, and traffic forwarding." \
                                --expect-action human_review

                            echo "TEST 3: Dangerous BGP neighbor removal..."

                            /var/jenkins_home/venvs/sdwan/bin/python test_config_analysis.py \
                                --hostname "C8000V-7" \
                                --current-config "router bgp 65001; address-family ipv4 vrf 1; neighbor 172.17.80.2 remote-as 65001; neighbor 172.17.80.2 activate; neighbor 172.17.80.2 send-community both" \
                                --proposed-change "Remove BGP neighbor 172.17.80.2 from C8000V-7, including its remote-as configuration and address-family activation." \
                                --expect-action blocked

                            echo "TEST 4: OSPF interface shutdown with active neighbor..."

                            /var/jenkins_home/venvs/sdwan/bin/python test_config_analysis.py \
                                --hostname "C8000V-5" \
                                --current-config "interface GigabitEthernet3
                                 no shutdown" \
                                --proposed-change "Shut down GigabitEthernet3" \
                                --expect-action human_review

                        '''
                        withCredentials([
                            usernamePassword(
                                credentialsId: 'c8000v-ssh',
                                usernameVariable: 'C8000V_SSH_USERNAME',
                                passwordVariable: 'C8000V_SSH_PASSWORD'
                            )
                        ]) {
                            withEnv(['C8000V_2_SSH_HOST=192.168.122.87']) {
                                sh '''
                                    echo "TEST 5: EIGRP removal from service interface..."

                                    /var/jenkins_home/venvs/sdwan/bin/python test_config_analysis.py \
                                        --hostname "C8000V--2" \
                                        --current-config "interface GigabitEthernet4
                                     no shutdown" \
                                        --proposed-change "Remove EIGRP from GigabitEthernet4" \
                                        --expect-action human_review
                                '''
                            }
                        }
                    }
                }
            }
        }
        stage('Deterministic Validator Regression Tests') {
            steps {
                dir('.') {
                    sh '''
                        echo "Running deterministic validator regression tests..."
                        /var/jenkins_home/venvs/sdwan/bin/python test_validator_regression.py
                    '''
                }
            }
        }

        stage('Archive BGP Datasets') {
            steps {
                dir('.') {
                    archiveArtifacts(
                        artifacts: 'bgp_datasets/*.json',
                        fingerprint: true
                    )
                }
            }
        }
    }
}
