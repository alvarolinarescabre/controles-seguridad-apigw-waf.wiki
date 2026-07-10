# Controles de Seguridad AWS Config — Cumplimiento Continuo con Remediación Automática

## Objetivo

GuardDuty detecta amenazas; Inspector detecta vulnerabilidades de software; **Config detecta configuraciones que se desvían de tu política** — un bucket S3 que alguien hizo público sin querer, un Security Group con el puerto 22 abierto a `0.0.0.0/0`. Vas a desplegar una regla de Config que vigila continuamente esto último, provocar la infracción a propósito, y dejar que se remedie sola — sin que nadie tenga que estar mirando un dashboard.

## Config frente al resto de la familia de seguridad (ya completa)

| Servicio | Qué vigila | Cuándo actúa |
|---|---|---|
| GuardDuty | Comportamiento/amenazas activas | En tiempo real, ante actividad sospechosa |
| Inspector | Vulnerabilidades de software conocidas | Continuamente, contra bases de datos de CVEs |
| **Config** | **Desviaciones de configuración respecto a una regla que tú defines** | **En cuanto cualquier recurso cambia** |
| Security Hub | Todo lo anterior, agregado y priorizado | Pasivo — solo consume |

Config es el único de los cuatro que evalúa **tu propia definición de "correcto"**, no una base de datos de amenazas o CVEs mantenida por AWS — la regla que vas a desplegar (SSH abierto a internet) es una decisión de política tuya, no una firma de ataque conocida.

## Arquitectura

```
   Cualquier cambio en un Security Group
              │
              ▼
   AWS Config Recorder (detecta el cambio)
              │
              ▼
   Config Rule: restricted-ssh
   (¿el puerto 22 esta abierto a 0.0.0.0/0?)
              │
        NON_COMPLIANT
              │
              ▼
   Remediation Action (SSM Automation Document)
   → revoca automaticamente la regla de ingress ofensiva
```

## Prerrequisitos

- AWS CLI configurado, región `eu-west-1`.

## Paso 1: Despliega el Config Recorder, la regla, y la remediación automática

Guarda como `modulo13-aws-config.yaml`:

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: 'Modulo 13 - AWS Config - cumplimiento continuo con remediacion automatica'

Resources:

  ConfigVpc:
    Type: 'AWS::EC2::VPC'
    Properties:
      CidrBlock: '10.180.0.0/16'
      EnableDnsSupport: true
      EnableDnsHostnames: true

  ConfigBucket:
    Type: 'AWS::S3::Bucket'
    Properties:
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' }

  ConfigBucketPolicy:
    Type: 'AWS::S3::BucketPolicy'
    Properties:
      Bucket: !Ref ConfigBucket
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: { Service: 'config.amazonaws.com' }
            Action: 's3:PutObject'
            Resource: !Sub '${ConfigBucket.Arn}/*'
            Condition:
              StringEquals: { 's3:x-amz-acl': 'bucket-owner-full-control' }
          - Effect: Allow
            Principal: { Service: 'config.amazonaws.com' }
            Action: 's3:GetBucketAcl'
            Resource: !GetAtt ConfigBucket.Arn

  ConfigRole:
    Type: 'AWS::IAM::Role'
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: { Service: 'config.amazonaws.com' }
            Action: 'sts:AssumeRole'
      ManagedPolicyArns:
        - 'arn:aws:iam::aws:policy/service-role/AWS_ConfigRole'

  ConfigRecorder:
    Type: 'AWS::Config::ConfigurationRecorder'
    Properties:
      Name: 'Modulo13-Recorder'
      RoleARN: !GetAtt ConfigRole.Arn
      RecordingGroup:
        AllSupported: true
        IncludeGlobalResourceTypes: false

  DeliveryChannel:
    Type: 'AWS::Config::DeliveryChannel'
    Properties:
      S3BucketName: !Ref ConfigBucket

  ReglaSshRestringido:
    Type: 'AWS::Config::ConfigRule'
    DependsOn: ConfigRecorder
    Properties:
      ConfigRuleName: 'Modulo13-restricted-ssh'
      Source:
        Owner: 'AWS'
        SourceIdentifier: 'INCOMING_SSH_DISABLED'
      Scope:
        ComplianceResourceTypes:
          - 'AWS::EC2::SecurityGroup'

  RemediacionRole:
    Type: 'AWS::IAM::Role'
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: { Service: 'ssm.amazonaws.com' }
            Action: 'sts:AssumeRole'
      Policies:
        - PolicyName: 'RemediarSG'
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - 'ec2:RevokeSecurityGroupIngress'
                  - 'ec2:DescribeSecurityGroups'
                Resource: '*'

  RemediacionAutomatica:
    Type: 'AWS::Config::RemediationConfiguration'
    Properties:
      ConfigRuleName: !Ref ReglaSshRestringido
      TargetType: 'SSM_DOCUMENT'
      TargetId: 'AWS-DisablePublicAccessForSecurityGroup'
      TargetVersion: '1'
      Automatic: true
      MaximumAutomaticAttempts: 3
      RetryAttemptSeconds: 60
      Parameters:
        GroupId:
          ResourceValue:
            Value: 'RESOURCE_ID'
        AutomationAssumeRole:
          StaticValue:
            Values: [ !GetAtt RemediacionRole.Arn ]

  SgDePrueba:
    Type: 'AWS::EC2::SecurityGroup'
    Properties:
      GroupDescription: 'SG de prueba - inicialmente sin reglas ofensivas'
      VpcId: !Ref ConfigVpc

Outputs:
  SgDePruebaId:
    Value: !GetAtt SgDePrueba.GroupId
  ConfigRuleName:
    Value: !Ref ReglaSshRestringido
```

Despliega:

```bash
aws cloudformation deploy \
  --template-file modulo13-aws-config.yaml \
  --stack-name Modulo13-AWSConfig \
  --capabilities CAPABILITY_IAM \
  --region eu-west-1
```

⏱️ Config tarda unos minutos en hacer su primera evaluación completa tras activarse.

## Paso 2: Confirma que el Security Group empieza como conforme (COMPLIANT)

```bash
SG_ID=$(aws cloudformation describe-stacks \
  --stack-name Modulo13-AWSConfig --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='SgDePruebaId'].OutputValue" --output text)

aws configservice get-compliance-details-by-resource \
  --resource-type 'AWS::EC2::SecurityGroup' \
  --resource-id "$SG_ID" \
  --region eu-west-1 \
  --query "EvaluationResults[].{Regla:EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName,Estado:ComplianceType}"
```

## Paso 3: Provoca la infracción a propósito

```bash
echo "Infraccion introducida a las $(date +%H:%M:%S)"

aws ec2 authorize-security-group-ingress \
  --group-id "$SG_ID" \
  --protocol tcp --port 22 --cidr 0.0.0.0/0 \
  --region eu-west-1
```

## Paso 4: Observa cómo Config lo detecta y se remedia solo

```bash
while true; do
  ESTADO=$(aws configservice get-compliance-details-by-resource \
    --resource-type 'AWS::EC2::SecurityGroup' \
    --resource-id "$SG_ID" --region eu-west-1 \
    --query "EvaluationResults[0].ComplianceType" --output text)
  echo "$(date +%H:%M:%S) - Estado de cumplimiento: $ESTADO"
  if [ "$ESTADO" == "COMPLIANT" ]; then
    echo "Remediado automaticamente a las $(date +%H:%M:%S)"
    break
  fi
  sleep 30
done
```

> Config no evalúa instantáneamente ante cada cambio — normalmente tarda entre 1 y varios minutos en detectar la desviación, y la remediación automática tiene su propio ciclo de reintento (`RetryAttemptSeconds: 60`). Ten paciencia con este bucle, puede tardar varios minutos en completar el ciclo entero.

## Paso 5: Confirma que la regla de ingress ofensiva desapareció

```bash
aws ec2 describe-security-groups --group-ids "$SG_ID" --region eu-west-1 \
  --query "SecurityGroups[0].IpPermissions"
```

No debe aparecer ninguna regla con puerto 22 abierto a `0.0.0.0/0` — Config la revocó automáticamente sin que nadie tuviera que responder a una alerta a las 3 AM.

## Paso 6: Consulta el historial completo de remediaciones ejecutadas

```bash
aws configservice describe-remediation-execution-status \
  --config-rule-name 'Modulo13-restricted-ssh' \
  --region eu-west-1 \
  --query "RemediationExecutionStatuses[].{Recurso:ResourceKey.resourceId,Estado:State,Pasos:StepDetails}"
```

## Paso 7: Limpieza

```bash
aws cloudformation delete-stack --stack-name Modulo13-AWSConfig --region eu-west-1
aws cloudformation wait stack-delete-complete --stack-name Modulo13-AWSConfig --region eu-west-1
```

> Si el `delete-stack` falla porque el bucket de Config tiene objetos dentro (los snapshots de configuración que Config fue guardando), vacíalo primero: `aws s3 rm s3://<nombre-del-bucket> --recursive --region eu-west-1`.

## Por qué la remediación automática no siempre es la respuesta correcta

Revocar automáticamente una regla de Security Group es de bajo riesgo — en el peor caso, alguien pierde acceso legítimo temporalmente y lo restaura a mano. Pero no todas las remediaciones automáticas son igual de seguras: terminar automáticamente una instancia "no conforme", por ejemplo, puede destruir producción por un falso positivo. La decisión de qué reglas llevan `Automatic: true` frente a cuáles solo generan una alerta para revisión humana es en sí misma una decisión de diseño de seguridad — no automatices lo que no puedas permitirte que se ejecute mal.

