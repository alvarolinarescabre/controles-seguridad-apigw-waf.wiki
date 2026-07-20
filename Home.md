# Práctica – Protección de API Gateway con WAF, CloudFront y Lambda Authorizer

## Objetivos

Al finalizar esta práctica serás capaz de:

- Proteger un API Gateway REGIONAL con AWS WAF a través de CloudFront
- Identificar y limitar el consumo de clientes B2B con API Keys + Usage Plans
- Evitar que un atacante se salte CloudFront invocando directamente el endpoint `execute-api`, usando un Lambda Authorizer con header secreto
- Diagnosticar los fallos más comunes en esta arquitectura (403 inesperados, WebACL en la región equivocada, headers no reenviados por CloudFront)

## Arquitectura

```
Partner ──HTTPS──▶ CloudFront ──▶ WAF (WebACL)
                        │
                        ▼
              API Gateway REGIONAL (eu-west-1)
                        │
              Lambda Authorizer (valida header secreto)
                        │
                        ▼
                 Lambda backend (demo)
```

## Prerrequisitos

- AWS CLI configurado, región por defecto `eu-west-1`
- Permisos para CloudFormation, API Gateway, Lambda, CloudFront, WAFv2, IAM
- `openssl` disponible en tu shell (para generar el secreto)

## Fase 0 – Backend de práctica (eu-west-1)

Despliega un API Gateway REGIONAL con un Lambda backend simple que simula tu "API de partners".
```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  FASE 0 - Backend de práctica: API Gateway REGIONAL + Lambda simple.
  Simula el "API de partners" que protegeremos en las fases siguientes.
  Región: eu-west-1

Resources:

  PartnersFunctionRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

  PartnersFunction:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: practica-waf-partners-backend
      Runtime: python3.12
      Handler: index.handler
      Role: !GetAtt PartnersFunctionRole.Arn
      Timeout: 5
      Code:
        ZipFile: |
          import json

          def handler(event, context):
              return {
                  "statusCode": 200,
                  "headers": {"Content-Type": "application/json"},
                  "body": json.dumps({
                      "message": "Acceso correcto al API de partners",
                      "path": event.get("path"),
                      "sourceIp": event.get("requestContext", {}).get("identity", {}).get("sourceIp")
                  })
              }

  PartnersApi:
    Type: AWS::ApiGateway::RestApi
    Properties:
      Name: practica-waf-partners-api
      EndpointConfiguration:
        Types:
          - REGIONAL

  PartnersResource:
    Type: AWS::ApiGateway::Resource
    Properties:
      RestApiId: !Ref PartnersApi
      ParentId: !GetAtt PartnersApi.RootResourceId
      PathPart: partners

  PartnersMethod:
    Type: AWS::ApiGateway::Method
    Properties:
      RestApiId: !Ref PartnersApi
      ResourceId: !Ref PartnersResource
      HttpMethod: GET
      AuthorizationType: NONE
      ApiKeyRequired: true
      Integration:
        Type: AWS_PROXY
        IntegrationHttpMethod: POST
        Uri: !Sub arn:aws:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/${PartnersFunction.Arn}/invocations

  PartnersFunctionPermission:
    Type: AWS::Lambda::Permission
    Properties:
      FunctionName: !Ref PartnersFunction
      Action: lambda:InvokeFunction
      Principal: apigateway.amazonaws.com
      SourceArn: !Sub arn:aws:execute-api:${AWS::Region}:${AWS::AccountId}:${PartnersApi}/*/*

  PartnersDeployment:
    Type: AWS::ApiGateway::Deployment
    DependsOn: PartnersMethod
    Properties:
      RestApiId: !Ref PartnersApi

  PartnersStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      RestApiId: !Ref PartnersApi
      DeploymentId: !Ref PartnersDeployment
      StageName: prod

Outputs:
  ApiId:
    Value: !Ref PartnersApi
    Export:
      Name: practica-waf-api-id

  ResourceId:
    Value: !Ref PartnersResource
    Export:
      Name: practica-waf-resource-id

  InvokeUrlDirect:
    Description: Endpoint directo (SIN protección) - lo usaremos para demostrar el bypass
    Value: !Sub https://${PartnersApi}.execute-api.${AWS::Region}.amazonaws.com/prod/partners
```

Despliegue

```bash
aws cloudformation deploy \
  --template-file 00-backend-eu-west-1.yaml \
  --stack-name practica-waf-backend \
  --region eu-west-1 \
  --capabilities CAPABILITY_IAM
```

Comprueba el endpoint directo (aún sin proteger):

```bash
DIRECT_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend \
  --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='InvokeUrlDirect'].OutputValue" \
  --output text)

echo $DIRECT_URL

curl -i "$DIRECT_URL"
```

**Resultado esperado:** `403 Forbidden` — el método exige API Key (`ApiKeyRequired: true`) y aún no tienes ninguna.

## Fase 1 – WAF en us-east-1
```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  WAF WebACL para proteger CloudFront delante de API Gateway (partners B2B).
  DEBE desplegarse en us-east-1, independientemente de la región del resto de la infra.

Parameters:
  AllowedDomain:
    Type: String
    Description: Dominio custom que servirá CloudFront (para bloquear Host distintos)
    Default: api.tudominio.com

  RateLimitPerIP:
    Type: Number
    Description: Máximo de requests por IP en ventana de 5 minutos
    Default: 2000

Resources:

  WebACL:
    Type: AWS::WAFv2::WebACL
    Properties:
      Name: partners-api-cloudfront-waf
      Scope: CLOUDFRONT
      DefaultAction:
        Allow: {}
      VisibilityConfig:
        SampledRequestsEnabled: true
        CloudWatchMetricsEnabled: true
        MetricName: partners-api-cloudfront-waf

      Rules:

        # 1. Bloquear si el Host no es tu dominio custom (evita domain fronting)
        - Name: EnforceHostHeader
          Priority: 0
          Action:
            Block: {}
          Statement:
            NotStatement:
              Statement:
                ByteMatchStatement:
                  FieldToMatch:
                    SingleHeader:
                      Name: host
                  PositionalConstraint: EXACTLY
                  SearchString: !Ref AllowedDomain
                  TextTransformations:
                    - Priority: 0
                      Type: LOWERCASE
          VisibilityConfig:
            SampledRequestsEnabled: true
            CloudWatchMetricsEnabled: true
            MetricName: EnforceHostHeader

        # 2. Rate limiting por IP (protección básica frente a abuso/DDoS L7)
        - Name: RateLimitPerIP
          Priority: 1
          Action:
            Block: {}
          Statement:
            RateBasedStatement:
              Limit: !Ref RateLimitPerIP
              AggregateKeyType: IP
          VisibilityConfig:
            SampledRequestsEnabled: true
            CloudWatchMetricsEnabled: true
            MetricName: RateLimitPerIP

        # 3. Managed Rule Group: Core Rule Set (SQLi, XSS, patrones genéricos)
        - Name: AWS-AWSManagedRulesCommonRuleSet
          Priority: 2
          OverrideAction:
            None: {}
          Statement:
            ManagedRuleGroupStatement:
              VendorName: AWS
              Name: AWSManagedRulesCommonRuleSet
          VisibilityConfig:
            SampledRequestsEnabled: true
            CloudWatchMetricsEnabled: true
            MetricName: AWS-AWSManagedRulesCommonRuleSet

        # 4. Managed Rule Group: reputación de IPs conocidas maliciosas
        - Name: AWS-AWSManagedRulesAmazonIpReputationList
          Priority: 3
          OverrideAction:
            None: {}
          Statement:
            ManagedRuleGroupStatement:
              VendorName: AWS
              Name: AWSManagedRulesAmazonIpReputationList
          VisibilityConfig:
            SampledRequestsEnabled: true
            CloudWatchMetricsEnabled: true
            MetricName: AWS-AWSManagedRulesAmazonIpReputationList

Outputs:
  WebACLArn:
    Description: ARN del WebACL - necesario para el stack de CloudFront (cross-region)
    Value: !GetAtt WebACL.Arn
    Export:
      Name: partners-api-webacl-arn

  WebACLId:
    Value: !Ref WebACL
    Export:
      Name: partners-api-webacl-id
```

Despliegue

```bash
aws cloudformation deploy \
  --template-file 01-waf-us-east-1.yaml \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --parameter-overrides AllowedDomain=dxxxxxxxxxxxxx.cloudfront.net RateLimitPerIP=2000
```

> **Nota:** el valor real de `AllowedDomain` (tu dominio de CloudFront) no lo sabrás hasta después de desplegar la Fase 2. Para esta primera pasada usa un placeholder; lo actualizarás al final del ejercicio (ver sección de "Cierre del círculo").

Guarda el ARN del WebACL:

```bash
WEBACL_ARN=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --query "Stacks[0].Outputs[?OutputKey=='WebACLArn'].OutputValue" \
  --output text)

echo $WEBACL_ARN
```

## Fase 2 – CloudFront + Authorizer + Usage Plan (eu-west-1)

Genera el secreto de origen:

```bash
SECRET=$(openssl rand -hex 32)
```

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  FASE 2 - CloudFront (con el dominio *.cloudfront.net, sin ACM/DNS custom para
  agilizar la práctica) + Lambda Authorizer (header secreto) + Usage Plan + API Keys
  de dos partners. Importa el ApiId de la Fase 0 automáticamente.
  Región: eu-west-1

Parameters:
  StageName:
    Type: String
    Default: prod

  WebACLArn:
    Type: String
    Description: ARN del WebACL de la Fase 1 (stack en us-east-1). Cópialo del Output.

  OriginSecretHeaderValue:
    Type: String
    NoEcho: true
    Description: Genera uno con - openssl rand -hex 32

Resources:

  UsagePlan:
    Type: AWS::ApiGateway::UsagePlan
    Properties:
      UsagePlanName: practica-waf-usage-plan
      ApiStages:
        - ApiId: !ImportValue practica-waf-api-id
          Stage: !Ref StageName
      Throttle:
        RateLimit: 5
        BurstLimit: 10
      Quota:
        Limit: 1000
        Period: MONTH

  PartnerAApiKey:
    Type: AWS::ApiGateway::ApiKey
    Properties:
      Name: practica-partner-a-key
      Enabled: true

  PartnerAUsagePlanKey:
    Type: AWS::ApiGateway::UsagePlanKey
    Properties:
      KeyId: !Ref PartnerAApiKey
      KeyType: API_KEY
      UsagePlanId: !Ref UsagePlan

  PartnerBApiKey:
    Type: AWS::ApiGateway::ApiKey
    Properties:
      Name: practica-partner-b-key
      Enabled: true

  PartnerBUsagePlanKey:
    Type: AWS::ApiGateway::UsagePlanKey
    Properties:
      KeyId: !Ref PartnerBApiKey
      KeyType: API_KEY
      UsagePlanId: !Ref UsagePlan

  # ── Lambda Authorizer: exige el header secreto que solo pondrá CloudFront ──
  OriginCheckAuthorizerRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: lambda.amazonaws.com
            Action: sts:AssumeRole
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

  OriginCheckAuthorizerFunction:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: practica-waf-origin-check-authorizer
      Runtime: python3.12
      Handler: index.handler
      Role: !GetAtt OriginCheckAuthorizerRole.Arn
      Timeout: 5
      Environment:
        Variables:
          EXPECTED_SECRET: !Ref OriginSecretHeaderValue
      Code:
        ZipFile: |
          import os

          def handler(event, context):
              headers = event.get("headers", {}) or {}
              incoming = headers.get("x-origin-verify", "")
              expected = os.environ["EXPECTED_SECRET"]
              effect = "Allow" if incoming == expected else "Deny"
              return {
                  "principalId": "cloudfront-origin",
                  "policyDocument": {
                      "Version": "2012-10-17",
                      "Statement": [{
                          "Action": "execute-api:Invoke",
                          "Effect": effect,
                          "Resource": event["methodArn"]
                      }]
                  }
              }

  OriginCheckAuthorizer:
    Type: AWS::ApiGateway::Authorizer
    Properties:
      Name: practica-origin-check-authorizer
      RestApiId: !ImportValue practica-waf-api-id
      Type: REQUEST
      IdentitySource: method.request.header.X-Origin-Verify
      AuthorizerUri: !Sub arn:aws:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/${OriginCheckAuthorizerFunction.Arn}/invocations
      AuthorizerResultTtlInSeconds: 0   # 0 en la práctica para ver cambios al instante; en producción sube esto

  OriginCheckAuthorizerPermission:
    Type: AWS::Lambda::Permission
    Properties:
      FunctionName: !Ref OriginCheckAuthorizerFunction
      Action: lambda:InvokeFunction
      Principal: apigateway.amazonaws.com
      SourceArn: !Sub
        - arn:aws:execute-api:${AWS::Region}:${AWS::AccountId}:${ApiId}/authorizers/${OriginCheckAuthorizer}
        - ApiId: !ImportValue practica-waf-api-id

  # ── CloudFront Distribution (dominio *.cloudfront.net, sin ACM) ──
  CloudFrontDistribution:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        Comment: Practica WAF - CloudFront delante del API de partners
        WebACLId: !Ref WebACLArn
        Origins:
          - Id: apigw-origin
            DomainName: !Sub
              - ${ApiId}.execute-api.${AWS::Region}.amazonaws.com
              - ApiId: !ImportValue practica-waf-api-id
            OriginPath: !Sub /${StageName}
            CustomOriginConfig:
              OriginProtocolPolicy: https-only
              OriginSSLProtocols:
                - TLSv1.2
            OriginCustomHeaders:
              - HeaderName: X-Origin-Verify
                HeaderValue: !Ref OriginSecretHeaderValue
        DefaultCacheBehavior:
          TargetOriginId: apigw-origin
          ViewerProtocolPolicy: redirect-to-https
          AllowedMethods:
            - GET
            - HEAD
            - OPTIONS
            - PUT
            - POST
            - PATCH
            - DELETE
          CachedMethods:
            - GET
            - HEAD
          CachePolicyId: 4135ea2d-6df8-44a3-9df3-4b5a84be39ad          # Managed-CachingDisabled
          OriginRequestPolicyId: b689b0a8-53d0-40ab-baf2-68738e2966ac  # Managed-AllViewerExceptHostHeader

Outputs:
  CloudFrontDomain:
    Value: !Sub https://${CloudFrontDistribution.DomainName}/partners

  DirectEndpointForBypassTest:
    Description: Usa este endpoint para demostrar que sin CloudFront, el Authorizer bloquea
    Value: !Sub
      - https://${ApiId}.execute-api.${AWS::Region}.amazonaws.com/${StageName}/partners
      - ApiId: !ImportValue practica-waf-api-id

  PartnerAKeyId:
    Value: !Ref PartnerAApiKey

  PartnerBKeyId:
    Value: !Ref PartnerBApiKey

  AuthorizerId:
    Value: !Ref OriginCheckAuthorizer
    Description: Necesario en la Fase 3 para asociar el Authorizer al método GET /partners
```

Despliega:

```bash
aws cloudformation deploy \
  --template-file 02-cloudfront-authorizer-eu-west-1.yaml \
  --stack-name practica-waf-edge \
  --region eu-west-1 \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
      WebACLArn=$WEBACL_ARN \
      OriginSecretHeaderValue=$SECRET
```

> El despliegue de CloudFront tarda entre 5 y 15 minutos en propagar (`Status: InProgress` → `Deployed`). Aprovecha este tiempo para revisar el código del Lambda Authorizer en la plantilla y entender qué valida.

## Fase 3 – Asociar el Authorizer al método

El Authorizer se crea pero no se asocia automáticamente (a propósito, para no romper métodos existentes en un API real). Tócalo manualmente:

```bash
API_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ApiId'].OutputValue" --output text)

RESOURCE_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-backend --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='ResourceId'].OutputValue" --output text)

AUTHORIZER_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='AuthorizerId'].OutputValue" --output text)

aws apigateway update-method \
  --rest-api-id $API_ID \
  --resource-id $RESOURCE_ID \
  --http-method GET \
  --region eu-west-1 \
  --patch-operations \
      op=replace,path=/authorizationType,value=CUSTOM \
      op=replace,path=/authorizerId,value=$AUTHORIZER_ID

aws apigateway create-deployment \
  --rest-api-id $API_ID \
  --stage-name prod \
  --region eu-west-1
```

## Validación

**1. Bypass bloqueado (endpoint directo, sin CloudFront):**

```bash
DIRECT_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='DirectEndpointForBypassTest'].OutputValue" --output text)

curl -i "$DIRECT_URL"
```
→ Esperado: `403` (el Authorizer deniega porque falta `X-Origin-Verify`)

**2. Acceso correcto vía CloudFront + API Key:**

```bash
CF_URL=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='CloudFrontDomain'].OutputValue" --output text)

PARTNER_A_KEY_ID=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='PartnerAKeyId'].OutputValue" --output text)

PARTNER_A_KEY_VALUE=$(aws apigateway get-api-key \
  --api-key $PARTNER_A_KEY_ID --include-value --region eu-west-1 \
  --query "value" --output text)

curl -i -H "x-api-key: $PARTNER_A_KEY_VALUE" "$CF_URL"
```
→ Esperado: `200` con el JSON del backend

**3. Acceso vía CloudFront SIN API Key:**

```bash
curl -i "$CF_URL"
```
→ Esperado: `403` (Usage Plan exige API Key)

## Cierre del círculo (opcional pero recomendado)

Ahora que conoces el dominio real de CloudFront, actualiza el WebACL para que la regla `EnforceHostHeader` apunte a él de verdad:

```bash
CF_DOMAIN=$(aws cloudformation describe-stacks \
  --stack-name practica-waf-edge --region eu-west-1 \
  --query "Stacks[0].Outputs[?OutputKey=='CloudFrontDomain'].OutputValue" --output text \
  | sed -E 's|https://([^/]+)/.*|\1|')

aws cloudformation deploy \
  --template-file 01-waf-us-east-1.yaml \
  --stack-name practica-waf-acl \
  --region us-east-1 \
  --parameter-overrides AllowedDomain=$CF_DOMAIN RateLimitPerIP=2000
```

## Troubleshooting común

| Síntoma | Causa probable | Solución |
|---|---|---|
| `403` incluso con API Key correcta | El Authorizer con `AuthorizerResultTtlInSeconds: 0` sigue en caché de una versión anterior del código | Verifica logs en CloudWatch (`/aws/lambda/practica-waf-origin-check-authorizer`) |
| CloudFront responde `502/504` | El `OriginRequestPolicy` no reenvía el header `x-api-key`, o el `CachePolicy` está cacheando una respuesta 403 antigua | Confirma que usas `Managed-AllViewerExceptHostHeader`; invalida caché si hace falta |
| Deploy del WAF falla con `InvalidParameterException` sobre `Scope` | Intentaste desplegar el stack de WAF en una región distinta de `us-east-1` | El WebACL de scope `CLOUDFRONT` **solo** se puede crear en `us-east-1`, aunque el resto esté en `eu-west-1` |
| `update-method` da `NotFoundException` | `API_ID` o `RESOURCE_ID` vacíos porque el stack de la Fase 0 no terminó de desplegar | Revisa `aws cloudformation describe-stacks --stack-name practica-waf-backend` y espera `CREATE_COMPLETE` |
| El bypass directo NO se bloquea | Olvidaste el paso de la Fase 3 (asociar el Authorizer al método) | Repite `update-method` + `create-deployment` |

## Cleanup (obligatorio)

Borra los stacks en **orden inverso** al despliegue:

```bash
aws cloudformation delete-stack --stack-name practica-waf-edge --region eu-west-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-edge --region eu-west-1

aws cloudformation delete-stack --stack-name practica-waf-acl --region us-east-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-acl --region us-east-1

aws cloudformation delete-stack --stack-name practica-waf-backend --region eu-west-1
aws cloudformation wait stack-delete-complete --stack-name practica-waf-backend --region eu-west-1
```

> La distribución de CloudFront puede tardar varios minutos en deshabilitarse antes de poder eliminarse del todo; si el delete del stack `practica-waf-edge` se queda colgado, es normal — espera.

## Preguntas para el alumno (evaluación)

1. ¿Por qué el WebACL de CloudFront debe crearse en `us-east-1` aunque el resto de la infraestructura esté en `eu-west-1`?
2. ¿Por qué una API Key **no** es un mecanismo de autenticación fuerte, y qué la complementa aquí?
3. Si quisieras que el Lambda Authorizer valide un JWT por partner en vez de un secreto compartido, ¿qué cambiarías en el código del Authorizer?
4. ¿Qué pasaría si `AuthorizerResultTtlInSeconds` estuviera a 300 en vez de 0, y rotases el secreto sin esperar ese tiempo?
