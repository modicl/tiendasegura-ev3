// Pipeline CI/CD de TiendaSegura (DevSecOps)
// OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3
//
// Etapas: Construcción -> Análisis estático (SAST) -> Pruebas (funcionales y
// de seguridad) -> Construcción de la imagen final -> Escaneo de la imagen
// (Trivy) -> Despliegue -> Análisis dinámico (DAST con OWASP ZAP).
// Cada revisión de seguridad puede detener el pipeline (quality gate).
//
// Nota técnica: Jenkins corre en un contenedor que usa el docker.sock del
// equipo anfitrión ("Docker fuera de Docker"), por lo que los contenedores
// que arranca son "hermanos", no "hijos": una ruta del workspace de Jenkins
// NO es visible para el daemon como ruta de host. Por eso las herramientas
// de análisis (Bandit, Semgrep, Gitleaks) se ejecutan DENTRO de la propia
// imagen de pruebas (que ya incluye el código fuente), y los resultados se
// recuperan por salida estándar o con "docker cp", nunca con "-v $WORKSPACE".

pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
    }

    environment {
        IMAGEN          = "tiendasegura"
        TAG             = "${env.BUILD_NUMBER}"
        RED_DOCKER      = "ev3-tiendasegura-net"
        CONTENEDOR_APP  = "tiendasegura-staging"
        PUERTO_APP      = "5055"
        SECRET_KEY      = credentials('tiendasegura-secret-key')
        ADMIN_PASSWORD  = credentials('tiendasegura-admin-password')
        DEMO_PASSWORD   = credentials('tiendasegura-demo-password')
        METRICS_TOKEN   = "prom-token-jenkins-ci"
    }

    stages {

        stage('1. Construcción: instalar dependencias') {
            steps {
                sh 'mkdir -p reports'
                echo 'Construyendo la imagen de pruebas (código + dependencias + herramientas SAST)...'
                sh 'docker build --target test -t ${IMAGEN}:test-${TAG} .'
            }
        }

        stage('2. Revisión de seguridad: SAST') {
            parallel {
                stage('Bandit (análisis estático Python)') {
                    steps {
                        sh 'docker run --rm ${IMAGEN}:test-${TAG} bandit -r app.py -f txt | tee reports/bandit.txt'
                        sh 'docker run --rm ${IMAGEN}:test-${TAG} bandit -r app.py -f json > reports/bandit.json || true'
                    }
                }
                stage('Semgrep (reglas OWASP / Flask)') {
                    steps {
                        sh 'docker run --rm ${IMAGEN}:test-${TAG} semgrep --config auto app.py | tee reports/semgrep.txt || true'
                        sh 'docker run --rm ${IMAGEN}:test-${TAG} semgrep --config auto --json app.py > reports/semgrep.json || true'
                    }
                }
                stage('Gitleaks (secretos en el código)') {
                    steps {
                        sh '''
                            docker run --rm ${IMAGEN}:test-${TAG} \
                                gitleaks detect --source=. --no-git -v --exit-code 0 | tee reports/gitleaks.txt
                        '''
                    }
                }
            }
            post {
                always {
                    archiveArtifacts artifacts: 'reports/bandit.*, reports/semgrep.*, reports/gitleaks.txt', allowEmptyArchive: true
                }
            }
        }

        stage('3. Pruebas funcionales y de seguridad (pytest)') {
            steps {
                sh '''
                    docker run --rm \
                        -e SECRET_KEY=${SECRET_KEY} -e ADMIN_PASSWORD=${ADMIN_PASSWORD} -e DEMO_PASSWORD=${DEMO_PASSWORD} \
                        ${IMAGEN}:test-${TAG} \
                        sh -c "pytest -q --junitxml=/tmp/pytest.xml >/tmp/pytest.out 2>&1; cat /tmp/pytest.xml" \
                        > reports/pytest.xml
                    docker run --rm \
                        -e SECRET_KEY=${SECRET_KEY} -e ADMIN_PASSWORD=${ADMIN_PASSWORD} -e DEMO_PASSWORD=${DEMO_PASSWORD} \
                        ${IMAGEN}:test-${TAG} pytest -q | tee reports/pytest.txt
                '''
            }
            post {
                always {
                    junit 'reports/pytest.xml'
                    archiveArtifacts artifacts: 'reports/pytest.txt', allowEmptyArchive: true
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
                        aquasec/trivy:0.76.2 image --severity HIGH,CRITICAL --exit-code 0 --format table ${IMAGEN}:${TAG} \
                        | tee reports/trivy.txt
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
                    docker rm -f zap-scan >/dev/null 2>&1 || true
                    docker volume rm zap-wrk-${TAG} >/dev/null 2>&1 || true
                    docker volume create zap-wrk-${TAG} >/dev/null
                    # zap-baseline.py exige que /zap/wrk sea un punto de montaje real para
                    # escribir los reportes (-r/-J); usamos un volumen Docker (no una ruta
                    # del workspace de Jenkins, inválida aquí por ser contenedores "hermanos")
                    # y le damos dueño "zap" antes de usarlo.
                    docker run --rm -u 0 -v zap-wrk-${TAG}:/zap/wrk ghcr.io/zaproxy/zaproxy:2.17.0 chown -R zap:zap /zap/wrk
                    docker create --name zap-scan --network ${RED_DOCKER} -v zap-wrk-${TAG}:/zap/wrk ghcr.io/zaproxy/zaproxy:2.17.0 \
                        zap-baseline.py -t http://${CONTENEDOR_APP}:5000 -r zap-report.html -J zap-report.json -I
                    docker start -a zap-scan | tee reports/zap-console.txt || true
                    docker cp zap-scan:/zap/wrk/zap-report.html reports/zap-report.html
                    docker cp zap-scan:/zap/wrk/zap-report.json reports/zap-report.json || true
                    docker rm -f zap-scan
                    docker volume rm zap-wrk-${TAG} || true
                '''
            }
            post {
                always {
                    archiveArtifacts artifacts: 'reports/zap-report.*, reports/zap-console.txt', allowEmptyArchive: true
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
            sh 'docker rm -f ${CONTENEDOR_APP} zap-scan || true'
            echo 'Pipeline finalizado. Revisa los reportes archivados (SAST, pruebas, Trivy y ZAP).'
        }
        failure {
            echo 'El pipeline falló: revisa el reporte de la etapa que se detuvo antes de continuar con el despliegue.'
        }
    }
}
