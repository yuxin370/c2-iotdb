/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.tsfile.read;

import org.apache.tsfile.read.common.Path;
import org.apache.tsfile.read.expression.ExpressionType;
import org.apache.tsfile.read.expression.IBinaryExpression;
import org.apache.tsfile.read.expression.IExpression;
import org.apache.tsfile.read.expression.impl.GlobalTimeExpression;
import org.apache.tsfile.read.expression.impl.SingleSeriesExpression;
import org.apache.tsfile.read.filter.basic.Filter;
import org.apache.tsfile.read.filter.factory.FilterFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** Separates predicates that can be evaluated independently on time and one value column. */
final class AuthenticatedExpressionAnalyzer {

  private AuthenticatedExpressionAnalyzer() {}

  static Analysis analyze(IExpression expression) {
    Node node = analyzeNode(expression);
    return node.supported
        ? Analysis.supported(node.timeFilter, node.valueFilters)
        : Analysis.unsupported();
  }

  static void collectValuePaths(IExpression expression, Consumer<Path> consumer) {
    if (expression == null || consumer == null) {
      return;
    }
    if (expression instanceof SingleSeriesExpression) {
      consumer.accept(((SingleSeriesExpression) expression).getSeriesPath());
      return;
    }
    if (expression instanceof IBinaryExpression) {
      IBinaryExpression binary = (IBinaryExpression) expression;
      collectValuePaths(binary.getLeft(), consumer);
      collectValuePaths(binary.getRight(), consumer);
    }
  }

  private static Node analyzeNode(IExpression expression) {
    if (expression == null || expression.getType() == ExpressionType.TRUE) {
      return Node.empty();
    }
    if (expression instanceof GlobalTimeExpression) {
      return Node.time(((GlobalTimeExpression) expression).getFilter().copy());
    }
    if (expression instanceof SingleSeriesExpression) {
      SingleSeriesExpression series = (SingleSeriesExpression) expression;
      return Node.value(series.getSeriesPath(), series.getFilter().copy());
    }
    if (!(expression instanceof IBinaryExpression)) {
      return Node.unsupported();
    }

    IBinaryExpression binary = (IBinaryExpression) expression;
    Node left = analyzeNode(binary.getLeft());
    Node right = analyzeNode(binary.getRight());
    if (!left.supported || !right.supported) {
      return Node.unsupported();
    }
    if (expression.getType() == ExpressionType.AND) {
      return and(left, right);
    }
    if (expression.getType() == ExpressionType.OR) {
      return or(left, right);
    }
    return Node.unsupported();
  }

  private static Node and(Node left, Node right) {
    Map<Path, Filter> valueFilters = new LinkedHashMap<>(left.valueFilters);
    for (Map.Entry<Path, Filter> entry : right.valueFilters.entrySet()) {
      valueFilters.merge(entry.getKey(), entry.getValue(), FilterFactory::and);
    }
    return Node.supported(FilterFactory.and(left.timeFilter, right.timeFilter), valueFilters);
  }

  private static Node or(Node left, Node right) {
    if (left.valueFilters.isEmpty() && right.valueFilters.isEmpty()) {
      return Node.time(FilterFactory.or(left.timeFilter, right.timeFilter));
    }
    if (left.timeFilter == null
        && right.timeFilter == null
        && left.valueFilters.size() == 1
        && right.valueFilters.size() == 1) {
      Map.Entry<Path, Filter> leftEntry = left.valueFilters.entrySet().iterator().next();
      Map.Entry<Path, Filter> rightEntry = right.valueFilters.entrySet().iterator().next();
      if (leftEntry.getKey().equals(rightEntry.getKey())) {
        return Node.value(
            leftEntry.getKey(), FilterFactory.or(leftEntry.getValue(), rightEntry.getValue()));
      }
    }
    return Node.unsupported();
  }

  static final class Analysis {
    private final boolean supported;
    private final Filter timeFilter;
    private final List<ValuePredicate> valuePredicates;

    private Analysis(boolean supported, Filter timeFilter, List<ValuePredicate> valuePredicates) {
      this.supported = supported;
      this.timeFilter = timeFilter;
      this.valuePredicates = valuePredicates;
    }

    private static Analysis supported(Filter timeFilter, Map<Path, Filter> valueFilters) {
      List<ValuePredicate> predicates = new ArrayList<>(valueFilters.size());
      for (Map.Entry<Path, Filter> entry : valueFilters.entrySet()) {
        predicates.add(new ValuePredicate(entry.getKey(), entry.getValue()));
      }
      return new Analysis(true, timeFilter, Collections.unmodifiableList(predicates));
    }

    private static Analysis unsupported() {
      return new Analysis(false, null, Collections.emptyList());
    }

    boolean isSupported() {
      return supported;
    }

    Filter getTimeFilter() {
      return timeFilter;
    }

    Filter getValueFilter() {
      return valuePredicates.size() == 1 ? valuePredicates.get(0).filter : null;
    }

    Path getValuePath() {
      return valuePredicates.size() == 1 ? valuePredicates.get(0).path : null;
    }

    List<ValuePredicate> getValuePredicates() {
      return valuePredicates;
    }
  }

  static final class ValuePredicate {
    private final Path path;
    private final Filter filter;

    private ValuePredicate(Path path, Filter filter) {
      this.path = path;
      this.filter = filter;
    }

    Path getPath() {
      return path;
    }

    Filter getFilter() {
      return filter;
    }
  }

  private static final class Node {
    private final boolean supported;
    private final Filter timeFilter;
    private final Map<Path, Filter> valueFilters;

    private Node(boolean supported, Filter timeFilter, Map<Path, Filter> valueFilters) {
      this.supported = supported;
      this.timeFilter = timeFilter;
      this.valueFilters = valueFilters;
    }

    private static Node empty() {
      return supported(null, Collections.emptyMap());
    }

    private static Node supported(Filter timeFilter, Map<Path, Filter> valueFilters) {
      return new Node(true, timeFilter, valueFilters);
    }

    private static Node time(Filter filter) {
      return supported(filter, Collections.emptyMap());
    }

    private static Node value(Path path, Filter filter) {
      return supported(null, Collections.singletonMap(path, filter));
    }

    private static Node unsupported() {
      return new Node(false, null, Collections.emptyMap());
    }
  }
}
