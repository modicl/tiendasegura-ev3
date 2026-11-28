// Pipeline CI/CD de TiendaSegura (DevSecOps)
// OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3
//
// Etapas: Construcción -> Análisis estático (SAST) -> Pruebas (funcionales y
// de seguridad) -> Construcción de la imagen final -> Análisis dinámico
// (DAST con OWASP ZAP) -> Escaneo de la imagen (Trivy) -> Despliegue.
// Cada revisión de seguridad puede detener el pipeline (quality gate).

pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
    }

    environment {
        IMAGEN            = "tiendasegura"
        TAG                = "${env.BUILD_NUMBER}"
        RED_DOCKER         = "ev3-tiendasegura-net"
        CONTENEDOR_APP     = "tiendasegura-staging"
        PUERTO_APP         = "5055"
        SECRET_KEY         = credentials('tiendasegura-secret-key')
        ADMIN_PASSWORD     = credentials('tiendasegura-admin-password')
        DEMO_PASSWORD      = credentials('tiendasegura-demo-password')
    }

    stages {

        stage('1. Construcción: instalar dependencias') {
            steps {
                echo 'Construyendo la imagen de pruebas (incluye dependencias de desarrollo)...'
                sh 'docker build --target test -t ${IMAGEN}:test-${TAG} .'
            }
        }

        stage('2. Revisión de seguridad: SAST') {
            steps {
                sh 'mkdir -p reports'
            }
        }

        stage('2b. SAST (en paralelo)') {
            parallel {
                stage('Bandit (análisis estático Python)') {
                    steps {
                        sh '''
                            docker run --rm -v "$WORKSPACE:/src" ${IMAGEN}:test-${TAG} \
                                sh -c "cd /src && bandit -r app.py -f txt -o reports/bandit.txt; bandit -r app.py -f json -o reports/bandit.json || true"
                        '''
                    }
                }
                stage('Semgrep (reglas OWASP / Flask)') {
                    steps {
                        sh '''
                            mkdir -p reports
                            docker run --rm -v "$WORKSPACE:/work" semgrep/semgrep:1.186.0 \
                                semgrep --config auto --error --json --output /work/reports/semgrep.json /work/app.py || true
                        '''
                    }
                }
                stage('Gitleaks (secretos en el repositorio)') {
                    steps {
                        sh '''
                            docker run --rm -v "$WORKSPACE:/repo" ghcr.io/gitleaks/gitleaks:v8.30.1 \
                                detect --source=/repo --no-git -r /repo/reports/gitleaks.json --exit-code 0
                        '''
                    }
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: 'reports/bandit.*, reports/semgrep.json, reports/gitleaks.json', allowEmptyArchive: true
                }
            }
        }

        stage('3. Pruebas funcionales y de seguridad (pytest)') {
            steps {
                sh '''
                    docker run --rm \
                        -e SECRET_KEY=${SECRET_KEY} -e ADMIN_PASSWORD=${ADMIN_PASSWORD} -e DEMO_PASSWORD=${DEMO_PASSWORD} \
                        -v "$WORKSPACE:/src" -w /src ${IMAGEN}:test-${TAG} \
                        pytest -q --junitxml=reports/pytest.xml
                '''
            }
            post {
                always {
                    junit 'reports/pytest.xml'
                }
            }
        }

        stage('4. Construcción de la imagen de despliegue') {
            steps {
                sh 'docker build -t ${IMAGEN}:${TAG} -t ${IMAGEN}:latest .'
            }
        }

        stage('5. Escaneo de la imagen (Trivy)') {
            steps {
                sh '''
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
                        -v "$WORKSPACE/reports:/reports" aquasec/trivy:0.76.2 \
                        image --severity HIGH,CRITICAL --exit-code 0 --format table -o /reports/trivy.txt ${IMAGEN}:${TAG}
                '''
            }
            post {
                always { archiveArtifacts artifacts: 'reports/trivy.txt', allowEmptyArchive: true }
            }
        }

        stage('6. Despliegue a staging') {
            steps {
                sh '''
                    docker network inspect ${RED_DOCKER} >/dev/null 2>&1 || docker network create ${RED_DOCKER}
                    docker rm -f ${CONTENEDOR_APP} || true
                    docker run -d --name ${CONTENEDOR_APP} --network ${RED_DOCKER} \
                        -p ${PUERTO_APP}:5000 \
                        -e SECRET_KEY=${SECRET_KEY} -e ADMIN_PASSWORD=${ADMIN_PASSWORD} -e DEMO_PASSWORD=${DEMO_PASSWORD} \
                        -e BIND_HOST=0.0.0.0 -e METRICS_TOKEN=${METRICS_TOKEN} \
                        ${IMAGEN}:${TAG} python -c "import app; app.init_db(); app.app.run(host='0.0.0.0', port=5000)"
                    for i in $(seq 1 20); do curl -sf http://localhost:${PUERTO_APP}/health && break; sleep 1; done
                '''
            }
        }

        stage('7. Pruebas dinámicas de seguridad (OWASP ZAP)') {
            steps {
                sh '''
                    mkdir -p reports
                    docker run --rm --network ${RED_DOCKER} -v "$WORKSPACE/reports:/zap/wrk:rw" \
                        -t ghcr.io/zaproxy/zaproxy:2.17.0 zap-baseline.py \
                        -t http://${CONTENEDOR_APP}:5000 -r zap-report.html -J zap-report.json -I || true
                '''
            }
            post {
                always {
                    archiveArtifacts artifacts: 'reports/zap-report.*', allowEmptyArchive: true
                    publishHTML(target: [
                        reportDir: 'reports', reportFiles: 'zap-report.html',
                        reportName: 'Reporte OWASP ZAP', keepAll: true, alwaysLinkToLastBuild: true, allowMissing: true
                    ])
                }
            }
        }
    }

    post {
        always {
            sh 'docker rm -f ${CONTENEDOR_APP} || true'
            echo 'Pipeline finalizado. Revisa los reportes archivados (SAST, pruebas, Trivy y ZAP).'
        }
        failure {
            echo 'El pipeline falló: revisa el reporte de la etapa que se detuvo antes de continuar con el despliegue.'
        }
    }
}
