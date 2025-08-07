package extension;

import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IScannerInsertionPoint;
import burp.IScannerInsertionPointProvider;
import extension.gql.GqlQueryInjectionPoint;
import extension.gql.GqlQueryParser;
import extension.gql.GqlRequest;
import extension.gql.GqlRequestParser;
import extension.gql.GqlVariableInjectionPoint;
import extension.gql.GqlVariableParser;
import java.util.ArrayList;
import java.util.List;

public class InsertationPointProvider implements IScannerInsertionPointProvider {

  private IExtensionHelpers helpers;

  public InsertationPointProvider(IExtensionHelpers helpers) {
    this.helpers = helpers;
  }

  public List<IScannerInsertionPoint> getInsertionPoints(IHttpRequestResponse baseRequestResponse) {
    byte[] request = baseRequestResponse.getRequest();
    BurpRequest burpRequest = BurpRequest.from(request, helpers);

    GqlRequestParser gqlRequestParser = new GqlRequestParser();
    java.util.List<GqlRequest> requests = gqlRequestParser.parseBatch(burpRequest.getBodyAsString());

    List<IScannerInsertionPoint> insertionPoints = new ArrayList<>();
    int idx = 0;
    for (GqlRequest gqlRequest : requests) {
      List<IScannerInsertionPoint> queryPoints = parseInjectionPointsFromQuery(burpRequest, gqlRequest, idx, requests.size());
      List<IScannerInsertionPoint> varPoints = parseInjectionPointsFromVariables(burpRequest, gqlRequest, idx, requests.size());
      insertionPoints.addAll(queryPoints);
      insertionPoints.addAll(varPoints);
      idx++;
    }
    return insertionPoints;
  }

  private List<IScannerInsertionPoint> parseInjectionPointsFromQuery(BurpRequest burpRequest, GqlRequest gqlRequest, int batchIndex, int batchSize) {
    GqlQueryParser gqlQueryParser = new GqlQueryParser();
    List<GqlQueryInjectionPoint> injectionPoints = gqlQueryParser.extractInsertationPoints(gqlRequest.getQuery());

    List<IScannerInsertionPoint> insertionPoints = new ArrayList<>();
    for (GqlQueryInjectionPoint injectionPoint : injectionPoints) {
      InsertationPointQuery iPoint = new InsertationPointQuery(helpers, burpRequest, gqlRequest, injectionPoint, batchIndex, batchSize);
      insertionPoints.add(iPoint);
    }
    return insertionPoints;
  }

  private List<IScannerInsertionPoint> parseInjectionPointsFromVariables(BurpRequest burpRequest, GqlRequest gqlRequest, int batchIndex, int batchSize) {
    GqlVariableParser gqlVariableParser = new GqlVariableParser();
    List<GqlVariableInjectionPoint> injectionPoints = gqlVariableParser.extractInsertationPoints(gqlRequest.getVariables());

    List<IScannerInsertionPoint> insertionPoints = new ArrayList<>();
    for (GqlVariableInjectionPoint injectionPoint : injectionPoints) {
      InsertationPointVariable iPoint = new InsertationPointVariable(helpers, burpRequest, gqlRequest, injectionPoint, batchIndex, batchSize);
      insertionPoints.add(iPoint);
    }
    return insertionPoints;
  }
}
